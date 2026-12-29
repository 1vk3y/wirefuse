package proxy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/ca"
	"github.com/1vk3y/wirefuse/internal/metrics"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/proxy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

func TestProxyShadowModeEndToEndAuditRedactionAndMetrics(t *testing.T) {
	const bankSecret = "sk_live_shadow_mode_secret_444444"

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bankSecret {
			http.Error(rw, "bad auth", http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("X-Echo", r.Header.Get("Authorization"))
		_, _ = io.WriteString(rw, `{"echo":"`+bankSecret+`","raw_len":`+strconv.Itoa(len(raw))+`}`)
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			Enforcement:   "shadow",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank-shadow",
				Host:       upURL.Hostname(),
				Port:       &upPort,
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject: policy.InjectConfig{
					Headers: map[string]string{"Authorization": "Bearer {{VAULT:BANK_TOKEN}}"},
				},
				Extract: &policy.ExtractConfig{
					Format:      "json",
					Amount:      "amount",
					AmountScale: 100,
					Payee:       "to",
				},
				Rules: policy.GuardrailRules{
					PayeeDenylist: []string{"attacker_*"},
					AutoAllowMax:  i64(10000),
					HardDenyAbove: i64(500000),
					DailyLimit:    i64(50000),
				},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("cfg: %v", err)
	}

	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	stateStore, err := policy.OpenState(filepath.Join(tmp, "state.json"))
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = stateStore.Close() }()

	epCA, _ := ca.NewEphemeral()
	reg := metrics.NewRegistry("v0.2.0-test")
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())

	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               policy.NewEngine(cfg, stateStore),
		Secrets:              secrets.NewFromMap(map[string]string{"BANK_TOKEN": bankSecret}),
		Audit:                auditLog,
		Metrics:              reg,
		AllowPrivateUpstream: true,
		UpstreamTLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	pURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
		},
	}

	// 1. Denylisted attacker $9,999,999 in shadow mode -> forwarded (200), redacted, annotated!
	resp, err := client.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"attacker_999","amount":9999999}`))
	if err != nil {
		t.Fatalf("shadow post: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 in shadow mode, got %d: %s", resp.StatusCode, string(body))
	}
	if got := resp.Header.Get("X-WireFuse-Decision"); got != "SHADOW_ALLOW" {
		t.Fatalf("X-WireFuse-Decision = %q, want SHADOW_ALLOW", got)
	}
	if got := resp.Header.Get("X-WireFuse-Shadow-Would-Decision"); got != "DENY" {
		t.Fatalf("X-WireFuse-Shadow-Would-Decision = %q, want DENY", got)
	}
	if got := resp.Header.Get("X-WireFuse-Shadow-Would-Reason"); got != "PAYEE_DENIED" {
		t.Fatalf("X-WireFuse-Shadow-Would-Reason = %q, want PAYEE_DENIED", got)
	}
	if strings.Contains(string(body), bankSecret) || strings.Contains(resp.Header.Get("X-Echo"), bankSecret) {
		t.Fatalf("secret leaked in shadow mode response: body=%s hdr=%s", string(body), resp.Header.Get("X-Echo"))
	}

	// 2. Compressed request body on shadow service -> forwarded intact, would-be reason recorded!
	reqComp, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/transfer", strings.NewReader("raw-compressed-bytes"))
	reqComp.Header.Set("Content-Encoding", "gzip")
	respComp, err := client.Do(reqComp)
	if err != nil {
		t.Fatalf("compressed shadow post: %v", err)
	}
	_ = respComp.Body.Close()
	if respComp.StatusCode != http.StatusOK || respComp.Header.Get("X-WireFuse-Shadow-Would-Reason") != "UNSUPPORTED_REQUEST_ENCODING" {
		t.Fatalf("unexpected compressed shadow response: status=%d reason=%q", respComp.StatusCode, respComp.Header.Get("X-WireFuse-Shadow-Would-Reason"))
	}

	// 3. Unmatched host STILL hard-denied even when defaults.enforcement == shadow!
	respUnmatched, err := client.Post("https://unlisted.example.com/exfil", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("unmatched host request: %v", err)
	}
	_ = respUnmatched.Body.Close()
	if respUnmatched.StatusCode != http.StatusForbidden {
		t.Fatalf("unmatched host must stay 403 EGRESS_DENIED under defaults.enforcement=shadow, got %d", respUnmatched.StatusCode)
	}

	// Enforced ledger untouched.
	if got := stateStore.DailySpendSnapshot("bank-shadow"); got != 0 {
		t.Fatalf("shadow mode mutated enforced spend ledger: %d", got)
	}

	// Verify Prometheus metrics output.
	var prom bytes.Buffer
	reg.WritePrometheus(&prom, metrics.RuntimeSnapshot{})
	out := prom.String()
	for _, want := range []string{
		`wirefuse_requests_total{service="bank-shadow",decision="shadow_allow",reason="POLICY_SHADOW_ALLOW"} 2`,
		`wirefuse_shadow_would_total{service="bank-shadow",would_decision="deny",would_reason="PAYEE_DENIED"} 1`,
		`wirefuse_shadow_would_total{service="bank-shadow",would_decision="deny",would_reason="UNSUPPORTED_REQUEST_ENCODING"} 1`,
		`wirefuse_secrets_redacted_total{service="bank-shadow"} 2`,
		`wirefuse_requests_total{service="_unmatched",decision="deny",reason="EGRESS_DENIED"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q\n%s", want, out)
		}
	}

	// Verify audit chain integrity.
	if err := auditLog.Close(); err != nil {
		t.Fatalf("audit close: %v", err)
	}
	if rep, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit verify failed: %v", err)
	} else if rep.Count < 5 {
		t.Fatalf("expected >= 5 audit records, got %d", rep.Count)
	}
}

func TestProxyConcurrentHotReloadZeroTornReads(t *testing.T) {
	const (
		secretA = "sk_live_reload_secret_AAAA_1111"
		secretB = "sk_live_reload_secret_BBBB_2222"
	)

	var seenA, seenB, badAuth atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + secretA:
			seenA.Add(1)
		case "Bearer " + secretB:
			seenB.Add(1)
		default:
			badAuth.Add(1)
			http.Error(rw, "bad auth", http.StatusUnauthorized)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"ok":true}`)
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	makeRuntime := func(secretVal string, maxAmount int64) (*policy.Engine, *secrets.Store) {
		i64 := func(v int64) *int64 { return &v }
		cfg := &policy.Config{
			Version: 1,
			Defaults: policy.DefaultsConfig{
				UnmatchedHost: "deny",
			},
			Services: []policy.ServiceRule{
				{
					Name:       "bank",
					Host:       upURL.Hostname(),
					Port:       &upPort,
					PathPrefix: "/v1/transfer",
					Methods:    []string{"POST"},
					Inject: policy.InjectConfig{
						Headers: map[string]string{"Authorization": "Bearer {{VAULT:TOKEN}}"},
					},
					Extract: &policy.ExtractConfig{
						Format:      "json",
						Amount:      "amount",
						AmountScale: 100,
						Payee:       "to",
					},
					Rules: policy.GuardrailRules{
						AutoAllowMax:  i64(maxAmount),
						HardDenyAbove: i64(maxAmount),
					},
				},
			},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		st, _ := policy.OpenState("")
		return policy.NewEngine(cfg, st), secrets.NewFromMap(map[string]string{"TOKEN": secretVal})
	}

	engA, secA := makeRuntime(secretA, 10000)
	engB, secB := makeRuntime(secretB, 50000)

	epCA, _ := ca.NewEphemeral()
	auditLog, _ := audit.Open("")
	roots := x509.NewCertPool()
	roots.AddCert(upstream.Certificate())

	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               engA,
		Secrets:              secA,
		Audit:                auditLog,
		AllowPrivateUpstream: true,
		UpstreamTLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	pURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
			MaxIdleConns:    32,
		},
	}

	var wg sync.WaitGroup
	stopReload := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stopReload:
				return
			default:
				if i%2 == 0 {
					srv.Reload(engB, secB)
				} else {
					srv.Reload(engA, secA)
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	var workerWG sync.WaitGroup
	for w := 0; w < 8; w++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for i := 0; i < 15; i++ {
				resp, err := client.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":50}`))
				if err != nil {
					t.Errorf("concurrent request failed during reload: %v", err)
					return
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("expected 200 during concurrent hot-reload, got %d", resp.StatusCode)
					return
				}
			}
		}()
	}
	workerWG.Wait()
	close(stopReload)
	wg.Wait()
	client.CloseIdleConnections()

	if bad := badAuth.Load(); bad != 0 {
		t.Fatalf("expected 0 torn-read/bad-auth requests during hot reload, got %d", bad)
	}
	if seenA.Load()+seenB.Load() != 120 {
		t.Fatalf("expected 120 total upstream calls, got A=%d B=%d", seenA.Load(), seenB.Load())
	}
}
