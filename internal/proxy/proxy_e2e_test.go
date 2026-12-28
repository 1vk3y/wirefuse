package proxy_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wirefuse/wirefuse/internal/audit"
	"github.com/wirefuse/wirefuse/internal/ca"
	"github.com/wirefuse/wirefuse/internal/demo"
	"github.com/wirefuse/wirefuse/internal/hitl"
	"github.com/wirefuse/wirefuse/internal/policy"
	"github.com/wirefuse/wirefuse/internal/proxy"
	"github.com/wirefuse/wirefuse/internal/secrets"
)

func TestHoldModeApprovalAndGzipRedaction(t *testing.T) {
	const realSecret = "sk_live_GZIP_TEST_SECRET_777777"

	// Upstream returns gzip-compressed body intentionally echoing realSecret!
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		_, _ = gw.Write([]byte(`{"ok":true,"echo":"` + auth + `"}`))
		_ = gw.Close()
		_, _ = w.Write(buf.Bytes())
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	port, _ := strconv.Atoi(u.Port())
	i64 := func(v int64) *int64 { return &v }

	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalTTL:   "30s",
			ApprovalMode:  "hold",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       u.Hostname(),
				Port:       &port,
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject:     policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:BANK_KEY}}"}},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	st, _ := policy.OpenState("")
	eng := policy.NewEngine(cfg, st)
	auditLog, _ := audit.Open("")

	var gate *hitl.Gate
	notifier := hitl.NotifierFunc(func(_ context.Context, ticket hitl.Ticket) error {
		go func() {
			time.Sleep(25 * time.Millisecond)
			_, _ = gate.Approve(ticket.ID, "auto-approved in test")
		}()
		return nil
	})
	gate = hitl.NewGate(30*time.Second, "hold", notifier)
	epCA, err := ca.NewEphemeral()
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	upRoots := x509.NewCertPool()
	upRoots.AddCert(upstream.Certificate())

	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               eng,
		Secrets:              secrets.NewFromMap(map[string]string{"BANK_KEY": realSecret}),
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
	defer func() { _ = srv.Shutdown(context.Background()) }()

	pURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
		},
	}

	resp, err := client.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_hold","amount":250}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 after hold approval, got %d: %s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), realSecret) {
		t.Fatalf("gzip response leaked secret: %s", string(body))
	}
	if !strings.Contains(string(body), secrets.RedactedMarker) {
		t.Fatalf("expected redaction marker in response, got: %s", string(body))
	}
	if resp.Header.Get("X-WireFuse-Redacted") != "true" {
		t.Fatalf("expected X-WireFuse-Redacted=true header")
	}
}

func TestSSRFBlocksLoopbackAndMetadataByDefault(t *testing.T) {
	dial := proxy.SafeDialContext(false)
	for _, target := range []string{"127.0.0.1:80", "169.254.169.254:80", "10.0.0.1:443", "[::1]:443"} {
		conn, err := dial(context.Background(), "tcp", target)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected SSRF netguard to block %s", target)
		}
	}
}

func TestFullDemoPassesEndToEnd(t *testing.T) {
	var out bytes.Buffer
	if err := demo.Run(&out); err != nil {
		t.Fatalf("demo.Run failed: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ALL 7 SECURITY BOUNDARIES HELD") {
		t.Fatalf("unexpected demo output:\n%s", out.String())
	}
}
