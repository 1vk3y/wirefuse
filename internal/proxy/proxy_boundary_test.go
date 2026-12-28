package proxy_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wirefuse/wirefuse/internal/audit"
	"github.com/wirefuse/wirefuse/internal/ca"
	"github.com/wirefuse/wirefuse/internal/hitl"
	"github.com/wirefuse/wirefuse/internal/policy"
	"github.com/wirefuse/wirefuse/internal/proxy"
	"github.com/wirefuse/wirefuse/internal/secrets"
)

type testHarness struct {
	proxyAddr string
	proxyURL  *url.URL
	ca        *ca.CA
	gate      *hitl.Gate
	auditLog  *audit.ChainLogger
	client    *http.Client
	shutdown  func()
}

func startTestProxy(t *testing.T, cfg *policy.Config, sec map[string]string, gate *hitl.Gate, upCerts ...*x509.Certificate) *testHarness {
	t.Helper()
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}
	st, err := policy.OpenState("")
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	eng := policy.NewEngine(cfg, st)
	auditLog, err := audit.Open("")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	epCA, err := ca.NewEphemeral()
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	upRoots := x509.NewCertPool()
	for _, c := range upCerts {
		upRoots.AddCert(c)
	}

	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               eng,
		Secrets:              secrets.NewFromMap(sec),
		Gate:                 gate,
		Audit:                auditLog,
		AllowPrivateUpstream: true,
		UpstreamTLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: upRoots},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()

	pURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
		},
	}

	cleanup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	t.Cleanup(cleanup)

	return &testHarness{
		proxyAddr: ln.Addr().String(),
		proxyURL:  pURL,
		ca:        epCA,
		gate:      gate,
		auditLog:  auditLog,
		client:    client,
		shutdown:  cleanup,
	}
}

// TestHostHeaderSmugglingDefeated verifies that after establishing an HTTPS
// CONNECT tunnel, spoofing the inner HTTP Host header cannot:
//  1. Bypass egress policy (connecting to an unallowed host and sending Host: allowed)
//  2. Redirect an allowed CONNECT tunnel to another upstream host (or leak a spoofed Host header)
func TestHostHeaderSmugglingDefeated(t *testing.T) {
	var seenHostHeader atomic.Value
	var bankHits atomic.Int32
	bank := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bankHits.Add(1)
		seenHostHeader.Store(r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer bank.Close()

	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Errorf("CRITICAL: evil upstream was dialed during Host-header smuggling!")
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	bankURL, _ := url.Parse(bank.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())
	evilURL, _ := url.Parse(evil.URL)

	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalMode:  "async",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "allowed-bank",
				Host:       bankURL.Hostname(),
				Port:       &bankPort,
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject:     policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:BANK_KEY}}"}},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}

	h := startTestProxy(t, cfg, map[string]string{"BANK_KEY": "sk_live_SMUGGLE_TEST_12345"}, hitl.NewGate(time.Minute, "async", nil), bank.Certificate(), evil.Certificate())

	sendRawTunnelReq := func(connectTarget, spoofedHostHeader string) (*http.Response, string) {
		rawConn, err := net.DialTimeout("tcp", h.proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = rawConn.Close() }()

		_, err = fmt.Fprintf(rawConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", connectTarget, connectTarget)
		if err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(rawConn)
		connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read CONNECT resp: %v", err)
		}
		if connectResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 CONNECT, got %d", connectResp.StatusCode)
		}

		tlsConn := tls.Client(rawConn, &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            h.ca.CertPool(),
			InsecureSkipVerify: true, // client intentionally tests CONNECT/Host mismatch
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatalf("tls handshake: %v", err)
		}
		defer func() { _ = tlsConn.Close() }()

		payload := `{"to":"vendor_ok","amount":10}`
		rawReq := fmt.Sprintf(
			"POST /v1/transfer HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			spoofedHostHeader, len(payload), payload,
		)
		if _, err := io.WriteString(tlsConn, rawReq); err != nil {
			t.Fatalf("write inner req: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
		if err != nil {
			t.Fatalf("read inner resp: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(body)
	}

	// Attack A: CONNECT to evil port, spoof inner Host header as allowed bank!
	// WireFuse locks target to CONNECT host:port -> must return 403 EGRESS_DENIED and NEVER dial evil.
	respA, bodyA := sendRawTunnelReq(evilURL.Host, bankURL.Host)
	if respA.StatusCode != http.StatusForbidden || !strings.Contains(bodyA, "EGRESS_DENIED") {
		t.Fatalf("Attack A failed: expected 403 EGRESS_DENIED, got %d: %s", respA.StatusCode, bodyA)
	}

	// Attack B: CONNECT to allowed bank, spoof inner Host header as evil.attacker.com!
	// WireFuse locks target + canonicalizes outbound Host header back to bankURL.Host!
	respB, bodyB := sendRawTunnelReq(bankURL.Host, "evil.attacker.com")
	if respB.StatusCode != http.StatusOK {
		t.Fatalf("Attack B expected 200 to locked bank target, got %d: %s", respB.StatusCode, bodyB)
	}
	if gotHost, _ := seenHostHeader.Load().(string); gotHost != bankURL.Host {
		t.Fatalf("spoofed Host header leaked upstream: got %q, want %q", gotHost, bankURL.Host)
	}
	if bankHits.Load() != 1 {
		t.Fatalf("expected exactly 1 bank hit, got %d", bankHits.Load())
	}
}

// TestConcurrentApprovalRaceEndToEnd launches 20 simultaneous HTTPS requests
// carrying the exact same approved single-use ticket ID and verifies that
// strictly 1 settles upstream and the remaining 19 fail with 403.
func TestConcurrentApprovalRaceEndToEnd(t *testing.T) {
	var settled atomic.Int32
	var leakedHeader atomic.Bool

	bank := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(hitl.ApprovalHeader) != "" {
			leakedHeader.Store(true)
		}
		settled.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"SETTLED"}`))
	}))
	defer bank.Close()

	u, _ := url.Parse(bank.URL)
	port, _ := strconv.Atoi(u.Port())
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalMode:  "async",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       u.Hostname(),
				Port:       &port,
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject:     policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:KEY}}"}},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules: policy.GuardrailRules{
					AutoAllowMax: i64(10000),
					DailyLimit:   i64(50000), // $500; $250 transfer must only be counted once!
				},
			},
		},
	}

	gate := hitl.NewGate(time.Minute, "async", nil)
	h := startTestProxy(t, cfg, map[string]string{"KEY": "sk_live_CONCURRENT_RACE_123456"}, gate, bank.Certificate())

	payload := `{"to":"vendor_race","amount":250}`
	resp1, err := h.client.Post(bank.URL+"/v1/transfer", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("initial post: %v", err)
	}
	raw1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("expected 428, got %d: %s", resp1.StatusCode, string(raw1))
	}
	var esc struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal(raw1, &esc)
	if _, err := gate.Approve(esc.ApprovalID, "single-use"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	const workers = 20
	var okCount, deniedCount atomic.Int32
	var start sync.WaitGroup
	start.Add(1)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, bank.URL+"/v1/transfer", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(hitl.ApprovalHeader, esc.ApprovalID)
			start.Wait()
			resp, err := h.client.Do(req)
			if err != nil {
				t.Errorf("concurrent do: %v", err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusForbidden:
				deniedCount.Add(1)
			default:
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		}()
	}
	start.Done()
	wg.Wait()

	if settled.Load() != 1 || okCount.Load() != 1 || deniedCount.Load() != workers-1 {
		t.Fatalf("approval race failure: settled=%d ok=%d denied=%d", settled.Load(), okCount.Load(), deniedCount.Load())
	}
	if leakedHeader.Load() {
		t.Fatal("internal X-WireFuse-Approval-ID header leaked to upstream")
	}

	// Verify daily limit was charged only once ($250 spent; another $100 transfer fits under $500).
	respAfter, err := h.client.Post(bank.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":100}`))
	if err != nil {
		t.Fatalf("post after race: %v", err)
	}
	_ = respAfter.Body.Close()
	if respAfter.StatusCode != http.StatusOK {
		t.Fatalf("expected follow-up $100 transfer to succeed under $500 cap, got %d", respAfter.StatusCode)
	}
}

// TestHoldDenyRefundsDailySpendAndBodyLimits verifies spend rollback on HITL
// denial, max_body_bytes enforcement, missing secret fail-closed, and invalid
// proxy requests.
func TestHoldDenyRefundsDailySpendAndBodyLimits(t *testing.T) {
	bank := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("api_key") != "sk_query_secret_123456" {
			http.Error(w, "missing query key", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer bank.Close()

	u, _ := url.Parse(bank.URL)
	port, _ := strconv.Atoi(u.Port())
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalMode:  "hold",
			MaxBodyBytes:  256,
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       u.Hostname(),
				Port:       &port,
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject: policy.InjectConfig{
					Query: map[string]string{"api_key": "{{VAULT:QUERY_KEY}}"},
				},
				Extract: &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules: policy.GuardrailRules{
					AutoAllowMax: i64(10000), // $100
					DailyLimit:   i64(20000), // $200
				},
			},
			{
				Name:       "missing-secret-svc",
				Host:       u.Hostname(),
				Port:       &port,
				PathPrefix: "/v1/missing",
				Methods:    []string{"POST"},
				Inject:     policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:DOES_NOT_EXIST}}"}},
			},
		},
	}

	var gate *hitl.Gate
	gate = hitl.NewGate(5*time.Second, "hold", hitl.NotifierFunc(func(_ context.Context, tk hitl.Ticket) error {
		go func() {
			time.Sleep(15 * time.Millisecond)
			_, _ = gate.Deny(tk.ID, "denied by reviewer")
		}()
		return nil
	}))
	h := startTestProxy(t, cfg, map[string]string{"QUERY_KEY": "sk_query_secret_123456"}, gate, bank.Certificate())

	// 1. $180 transfer is held and denied -> must return 403 and refund daily spend reservation.
	rDeny, err := h.client.Post(bank.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_a","amount":180}`))
	if err != nil {
		t.Fatalf("denied transfer: %v", err)
	}
	_ = rDeny.Body.Close()
	if rDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after hold deny, got %d", rDeny.StatusCode)
	}

	// 2. Two $95 auto-allowed transfers ($190 <= $200) must now succeed because $180 was refunded!
	for i := 0; i < 2; i++ {
		rOK, err := h.client.Post(bank.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":95}`))
		if err != nil {
			t.Fatalf("allowed transfer %d: %v", i, err)
		}
		_ = rOK.Body.Close()
		if rOK.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on transfer %d after refund, got %d", i, rOK.StatusCode)
		}
	}

	// 3. Oversized request body (> 256 bytes) -> 413 REQUEST_TOO_LARGE.
	huge := `{"to":"` + strings.Repeat("a", 300) + `","amount":1}`
	rLarge, err := h.client.Post(bank.URL+"/v1/transfer", "application/json", strings.NewReader(huge))
	if err != nil {
		t.Fatalf("large post: %v", err)
	}
	_ = rLarge.Body.Close()
	if rLarge.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 REQUEST_TOO_LARGE, got %d", rLarge.StatusCode)
	}

	// 4. Missing secret key -> 502 SECRET_UNAVAILABLE (fail-closed).
	rMiss, err := h.client.Post(bank.URL+"/v1/missing", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("missing secret post: %v", err)
	}
	bMiss, _ := io.ReadAll(rMiss.Body)
	_ = rMiss.Body.Close()
	if rMiss.StatusCode != http.StatusBadGateway || !strings.Contains(string(bMiss), "SECRET_UNAVAILABLE") {
		t.Fatalf("expected 502 SECRET_UNAVAILABLE, got %d: %s", rMiss.StatusCode, string(bMiss))
	}

	// 5. Direct non-proxy request to proxy listener -> 400 INVALID_PROXY_REQUEST.
	rDirect, err := http.Get("http://" + h.proxyAddr + "/healthz")
	if err != nil {
		t.Fatalf("direct get: %v", err)
	}
	_ = rDirect.Body.Close()
	if rDirect.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-proxy direct request, got %d", rDirect.StatusCode)
	}
}
