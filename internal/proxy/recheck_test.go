package proxy_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wirefuse/wirefuse/internal/audit"
	"github.com/wirefuse/wirefuse/internal/ca"
	"github.com/wirefuse/wirefuse/internal/hitl"
	"github.com/wirefuse/wirefuse/internal/policy"
	"github.com/wirefuse/wirefuse/internal/proxy"
	"github.com/wirefuse/wirefuse/internal/secrets"
)

// TestTerminalAuditFailureReturnsCleanComplete503JSON verifies Codex R-P0-02:
// when terminal REQUEST_ALLOWED audit fails AFTER upstream returns `200 {}`,
// the client MUST receive a complete, parseable 503 JSON error (NEVER truncated
// with stale Content-Length: 2 / unexpected EOF!).
func TestTerminalAuditFailureReturnsCleanComplete503JSON(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}

	var auditLog *audit.ChainLogger
	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		// Simulate audit chain failing AFTER upstream executes the payment!
		_ = auditLog.Close()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":   {"application/json"},
				"Content-Length": {"2"},
			},
			Body: io.NopCloser(strings.NewReader("{}")),
		}, nil
	})

	_, _, auditLog, client, _, _ := startCustomTransportProxy(t, cfg, nil, rt)

	for i := 0; i < 3; i++ {
		resp, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
		if err != nil {
			t.Fatalf("iter %d post: %v", i, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			t.Fatalf("R-P0-02 REGRESSION (iter %d): truncated HTTP response on terminal audit failure: %v", i, readErr)
		}
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("iter %d expected 503, got %d: %s", i, resp.StatusCode, string(body))
		}
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("R-P0-02 REGRESSION (iter %d): invalid JSON body %q: %v", i, string(body), err)
		}
		if parsed["error"] != "AUDIT_UNAVAILABLE" || parsed["request_id"] == "" {
			t.Fatalf("unexpected error payload: %+v", parsed)
		}
		if i == 0 && parsed["upstream_executed"] != true {
			t.Fatalf("expected upstream_executed=true on post-dispatch audit failure, got %+v", parsed)
		}
	}
}

// TestTerminalLedgerPersistFailureDoesNotReturn200 verifies Codex R-P0-01:
// when DISPATCHING succeeded on disk, but MarkCommitted persistence fails after
// upstream responds, WireFuse MUST NOT return HTTP 200.
func TestTerminalLedgerPersistFailureDoesNotReturn200(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	statePath := filepath.Join(stateDir, "state.json")

	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules: policy.GuardrailRules{
					AutoAllowMax: i64(10000),
					DailyLimit:   i64(50000),
				},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	st, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st.Close() }()
	auditLog, _ := audit.Open("")
	epCA, _ := ca.NewEphemeral()

	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		// Make state directory read-only AFTER DISPATCHING was persisted so MarkCommitted fails!
		_ = os.Chmod(stateDir, 0o500)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
		}, nil
	})
	defer func() { _ = os.Chmod(stateDir, 0o700) }()

	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               policy.NewEngine(cfg, st),
		Gate:                 hitl.NewGate(time.Minute, "async", nil),
		Audit:                auditLog,
		AllowPrivateUpstream: true,
		UpstreamRoundTripper: rt,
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

	resp, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":25}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if rerr != nil {
		t.Fatalf("read body: %v", rerr)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("R-P0-01 REGRESSION: expected 503 LEDGER_PERSISTENCE_FAILED (NOT 200), got %d: %s", resp.StatusCode, string(body))
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("invalid JSON body: %v", err)
	}
	if parsed["error"] != "LEDGER_PERSISTENCE_FAILED" || parsed["upstream_executed"] != true || parsed["do_not_retry"] != true {
		t.Fatalf("unexpected ledger failure payload: %+v", parsed)
	}
}

// TestGracefulShutdownDrainsActiveConnectRequestWithoutTruncation verifies Codex R-P1-03.
func TestGracefulShutdownDrainsActiveConnectRequestWithoutTruncation(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		inUpstream := make(chan struct{})
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(inUpstream)
			time.Sleep(120 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"SETTLED","iter":` + strconv.Itoa(iter) + `}`))
		}))

		u, _ := url.Parse(upstream.URL)
		port, _ := strconv.Atoi(u.Port())
		cfg := &policy.Config{
			Version: 1,
			Services: []policy.ServiceRule{
				{
					Name:       "bank",
					Host:       u.Hostname(),
					Port:       &port,
					PathPrefix: "/v1/transfer",
					Methods:    []string{"POST"},
				},
			},
		}
		_ = cfg.NormalizeAndValidate()
		st, _ := policy.OpenState("")
		epCA, _ := ca.NewEphemeral()
		srv := proxy.New("127.0.0.1:0", proxy.Options{
			CA:                   epCA,
			Engine:               policy.NewEngine(cfg, st),
			AllowPrivateUpstream: true,
			UpstreamTLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
		})
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() { _ = srv.Serve(ln) }()

		pURL, _ := url.Parse("http://" + ln.Addr().String())
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(pURL),
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
			},
		}

		type res struct {
			status int
			body   string
			err    error
		}
		resCh := make(chan res, 1)
		go func() {
			resp, err := client.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{}`))
			if err != nil {
				resCh <- res{err: err}
				return
			}
			b, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			resCh <- res{status: resp.StatusCode, body: string(b), err: rerr}
		}()

		<-inUpstream
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		shutErr := srv.Shutdown(shutCtx)
		cancel()
		upstream.Close()

		got := <-resCh
		if shutErr != nil {
			t.Fatalf("iter %d Shutdown err: %v", iter, shutErr)
		}
		if got.err != nil || got.status != http.StatusOK || !strings.Contains(got.body, `"SETTLED"`) {
			t.Fatalf("R-P1-03 REGRESSION (iter %d): active CONNECT response truncated during Shutdown: %+v", iter, got)
		}
		if srv.ActiveTunnels() != 0 {
			t.Fatalf("iter %d expected 0 active tunnels after Shutdown, got %d", iter, srv.ActiveTunnels())
		}
	}
}

// TestStandardHTTPZlibDeflateNoContent204NotModified304AndPlainHTTP verifies
// Codex R-P2-01 (RFC 9110 zlib-wrapped deflate), R-P2-10 (204/304 headers),
// and handlePlainForward coverage.
func TestStandardHTTPZlibDeflateNoContent204NotModified304AndPlainHTTP(t *testing.T) {
	const realSec = "sk_live_ZLIB_DEFLATE_SECRET_555555"

	plainUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/zlib":
			var buf bytes.Buffer
			zw := zlib.NewWriter(&buf)
			_, _ = zw.Write([]byte(`{"echo":"` + realSec + `"}`))
			_ = zw.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "deflate")
			_, _ = w.Write(buf.Bytes())
		case "/v1/204":
			w.Header().Set("X-No-Content", "yes")
			w.WriteHeader(http.StatusNoContent)
		case "/v1/304":
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer plainUpstream.Close()

	u, _ := url.Parse(plainUpstream.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := &policy.Config{
		Version: 1,
		Services: []policy.ServiceRule{
			{
				Name:              "plain-local",
				Host:              u.Hostname(),
				Port:              &port,
				AllowInsecureHTTP: true,
				PathPrefix:        "/v1/",
				Methods:           []string{"GET"},
				Inject:            policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:KEY}}"}},
			},
		},
	}

	h := startTestProxy(t, cfg, map[string]string{"KEY": realSec}, hitl.NewGate(time.Minute, "async", nil))

	// 1. Standard RFC 9110 zlib-wrapped HTTP deflate -> decoded and 5-layer redacted!
	rZ, err := h.client.Get(plainUpstream.URL + "/v1/zlib")
	if err != nil {
		t.Fatalf("GET /v1/zlib: %v", err)
	}
	bZ, _ := io.ReadAll(rZ.Body)
	_ = rZ.Body.Close()
	if rZ.StatusCode != http.StatusOK || strings.Contains(string(bZ), realSec) || !strings.Contains(string(bZ), secrets.RedactedMarker) {
		t.Fatalf("R-P2-01 REGRESSION: standard zlib deflate failed: status=%d body=%s", rZ.StatusCode, string(bZ))
	}

	// 2. HTTP 204 No Content MUST NOT include Content-Length (RFC 9110 §8.6).
	r204, err := h.client.Get(plainUpstream.URL + "/v1/204")
	if err != nil {
		t.Fatalf("GET /v1/204: %v", err)
	}
	b204, _ := io.ReadAll(r204.Body)
	_ = r204.Body.Close()
	if r204.StatusCode != http.StatusNoContent || len(b204) != 0 || r204.Header.Get("Content-Length") != "" {
		t.Fatalf("R-P2-10 REGRESSION: invalid 204 response: status=%d len=%d cl=%q", r204.StatusCode, len(b204), r204.Header.Get("Content-Length"))
	}

	// 3. HTTP 304 Not Modified preserves metadata without body.
	r304, err := h.client.Get(plainUpstream.URL + "/v1/304")
	if err != nil {
		t.Fatalf("GET /v1/304: %v", err)
	}
	b304, _ := io.ReadAll(r304.Body)
	_ = r304.Body.Close()
	if r304.StatusCode != http.StatusNotModified || len(b304) != 0 || r304.Header.Get("ETag") != `"v1"` {
		t.Fatalf("R-P2-10 REGRESSION: invalid 304 response: status=%d len=%d etag=%q", r304.StatusCode, len(b304), r304.Header.Get("ETag"))
	}
}

// TestApprovalCreationAuditFailureReturns503Not403 verifies Codex F-P2-08.
func TestApprovalCreationAuditFailureReturns503Not403(t *testing.T) {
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
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	st, _ := policy.OpenState("")
	auditLog, _ := audit.Open("")
	gate := hitl.NewGate(time.Minute, "async", nil)
	gate.SetAuditSink(func(ev string, _ hitl.Ticket) error {
		if ev == "APPROVAL_CREATED" {
			return io.ErrShortWrite
		}
		return nil
	})
	epCA, _ := ca.NewEphemeral()
	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               policy.NewEngine(cfg, st),
		Gate:                 gate,
		Audit:                auditLog,
		AllowPrivateUpstream: true,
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

	resp, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_new","amount":250}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "AUDIT_UNAVAILABLE") {
		t.Fatalf("F-P2-08 REGRESSION: expected 503 AUDIT_UNAVAILABLE on APPROVAL_CREATED audit failure, got %d: %s", resp.StatusCode, string(body))
	}
}
