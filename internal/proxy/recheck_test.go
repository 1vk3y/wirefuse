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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/ca"
	"github.com/1vk3y/wirefuse/internal/hitl"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/proxy"
	"github.com/1vk3y/wirefuse/internal/secrets"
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
		// Force checkpoint compaction on MarkCommitted and replace state.json with a
		// non-empty directory so MarkCommitted fails with a real OS rename error on Unix & Windows (RC-P2-06).
		st.SetCompactionThresholds(1, 0)
		_ = os.Remove(statePath)
		_ = os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
		}, nil
	})
	defer func() { _ = os.RemoveAll(statePath) }()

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

// TestFirstReserveAndVelocityPersistFailureBlocksSubsequentNoLimitService verifies Codex RC-P0-01
// end-to-end through the HTTP proxy: after first-write failure on ReserveDailySpend or
// CheckAndRecordVelocity, subsequent requests to a single-limit-only service MUST receive 503
// and reach the upstream 0 times.
func TestFirstReserveAndVelocityPersistFailureBlocksSubsequentNoLimitService(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		name     string
		firstURL string
	}{
		{name: "ReserveDailySpend", firstURL: "https://api.bank.test/v1/daily"},
		{name: "CheckAndRecordVelocity", firstURL: "https://api.bank.test/v1/velocity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			st, err := policy.OpenState(statePath)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			defer func() { _ = st.Close() }()

			cfg := &policy.Config{
				Version: 1,
				Defaults: policy.DefaultsConfig{
					UnmatchedHost: "deny",
					ApprovalMode:  "async",
				},
				Services: []policy.ServiceRule{
					{
						Name:       "daily-svc",
						Host:       "api.bank.test",
						PathPrefix: "/v1/daily",
						Methods:    []string{"POST"},
						Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
						Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000), DailyLimit: i64(50000)},
					},
					{
						Name:       "velocity-svc",
						Host:       "api.bank.test",
						PathPrefix: "/v1/velocity",
						Methods:    []string{"POST"},
						Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
						Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000), MaxRequestsPerMinute: 5},
					},
					{
						Name:       "single-limit-only",
						Host:       "api.bank.test",
						PathPrefix: "/v1/single",
						Methods:    []string{"POST"},
						Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
						Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000)},
					},
				},
			}
			if err := cfg.NormalizeAndValidate(); err != nil {
				t.Fatalf("validate: %v", err)
			}

			var upstreamCalls atomic.Int32
			rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
				}, nil
			})
			auditLog, _ := audit.Open("")
			epCA, _ := ca.NewEphemeral()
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

			// Break state.json.wal target before first write so WAL open fails with a real OS error.
			walPath := statePath + ".wal"
			_ = os.Remove(walPath)
			if err := os.MkdirAll(filepath.Join(walPath, "blocker"), 0o700); err != nil {
				t.Fatalf("mkdir wal blocker: %v", err)
			}
			defer func() { _ = os.RemoveAll(walPath) }()
			resp1, err := client.Post(tc.firstURL, "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
			if err != nil {
				t.Fatalf("first post: %v", err)
			}
			_ = resp1.Body.Close()
			if resp1.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("expected 503 on first persistence failure, got %d", resp1.StatusCode)
			}
			if st.BrokenErr() == nil {
				t.Fatalf("RC-P0-01 REGRESSION (%s): BrokenErr() was nil after first failure", tc.name)
			}

			// Restore filesystem -> subsequent single-limit-only service MUST STILL be blocked with 0 upstream calls!
			_ = os.RemoveAll(walPath)
			resp2, err := client.Post("https://api.bank.test/v1/single", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
			if err != nil {
				t.Fatalf("second post: %v", err)
			}
			body2, _ := io.ReadAll(resp2.Body)
			_ = resp2.Body.Close()
			if resp2.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body2), "STATE_PERSISTENCE_ERROR") {
				t.Fatalf("RC-P0-01 REGRESSION (%s): expected 503 STATE_PERSISTENCE_ERROR for no-daily-limit service, got %d: %s", tc.name, resp2.StatusCode, string(body2))
			}
			if got := upstreamCalls.Load(); got != 0 {
				t.Fatalf("RC-P0-01 REGRESSION (%s): expected 0 upstream calls, got %d", tc.name, got)
			}
		})
	}
}

// TestManualDenialWithReleaseSpendFailureReturns503AndPreservesReason verifies Codex RC-P2-02:
// when a hold-mode approval is denied and ReleaseSpend fails to persist, the proxy MUST
// return HTTP 503 STATE_PERSISTENCE_ERROR (preserving original_error=APPROVAL_DENIED in body and audit).
func TestManualDenialWithReleaseSpendFailureReturns503AndPreservesReason(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")

	st, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st.Close() }()
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer func() { _ = auditLog.Close() }()

	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalMode:  "hold",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules: policy.GuardrailRules{
					AutoAllowMax:  i64(10000),
					EscalateAbove: i64(10000),
					DailyLimit:    i64(100000),
				},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	var gate *hitl.Gate
	gate = hitl.NewGate(time.Minute, "hold", hitl.NotifierFunc(func(_ context.Context, tk hitl.Ticket) error {
		go func() {
			// Force compaction on ReleaseSpend and break state.json BEFORE operator denies!
			st.SetCompactionThresholds(1, 0)
			_ = os.Remove(statePath)
			_ = os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700)
			_, _ = gate.Deny(tk.ID, "rejected by cfo")
		}()
		return nil
	}))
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

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("RC-P2-02 REGRESSION: expected 503 STATE_PERSISTENCE_ERROR on manual deny + release failure, got %d: %s", resp.StatusCode, string(body))
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if parsed["error"] != "STATE_PERSISTENCE_ERROR" || parsed["original_error"] != "APPROVAL_DENIED" {
		t.Fatalf("RC-P2-02 REGRESSION: unexpected error payload: %+v", parsed)
	}
	if st.BrokenErr() == nil {
		t.Fatal("expected BrokenErr to be set after ReleaseSpend failure")
	}

	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(string(auditData), "STATE_PERSISTENCE_ERROR") || !strings.Contains(string(auditData), "original_reason=APPROVAL_DENIED") {
		t.Fatalf("RC-P2-02 REGRESSION: audit log missing original_reason=APPROVAL_DENIED: %s", string(auditData))
	}
}

// TestHoldAuditSuccessAfterCloseOrCancelNeverCallsUpstream verifies Codex V-P1-04
// end-to-end through the HTTP proxy:
//  1. Gate.Close() during APPROVAL_APPROVED audit (which succeeds) -> 0 upstream calls.
//  2. Caller cancel during APPROVAL_APPROVED audit (which succeeds) -> 0 upstream calls
//     even on a subsequent identical-intent retry!
func TestHoldAuditSuccessAfterCloseOrCancelNeverCallsUpstream(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	makeCfg := func() *policy.Config {
		cfg := &policy.Config{
			Version: 1,
			Defaults: policy.DefaultsConfig{
				UnmatchedHost: "deny",
				ApprovalMode:  "hold",
			},
			Services: []policy.ServiceRule{
				{
					Name:       "bank",
					Host:       "api.bank.test",
					PathPrefix: "/v1/transfer",
					Methods:    []string{"POST"},
					Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
					Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000), EscalateAbove: i64(10000)},
				},
			},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return cfg
	}

	t.Run("CloseDuringApprovalAuditNeverDispatches", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
			}, nil
		})
		st, _ := policy.OpenState("")
		auditLog, _ := audit.Open("")
		epCA, _ := ca.NewEphemeral()
		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		gate := hitl.NewGate(time.Minute, "hold", nil)
		gate.SetAuditSink(func(ev string, _ hitl.Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				close(auditEntered)
				<-releaseAudit
			}
			return nil
		})
		srv := proxy.New("127.0.0.1:0", proxy.Options{
			CA:                   epCA,
			Engine:               policy.NewEngine(makeCfg(), st),
			Gate:                 gate,
			Audit:                auditLog,
			AllowPrivateUpstream: true,
			UpstreamRoundTripper: rt,
		})
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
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

		respCh := make(chan int, 1)
		go func() {
			resp, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_new","amount":250}`))
			if err != nil {
				respCh <- -1
				return
			}
			_ = resp.Body.Close()
			respCh <- resp.StatusCode
		}()

		var tkID string
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if p := gate.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if tkID == "" {
			t.Fatal("pending ticket not created")
		}
		go func() { _, _ = gate.Approve(tkID, "ops") }()
		<-auditEntered

		gate.Close()
		close(releaseAudit)

		status := <-respCh
		if status == http.StatusOK || upstreamCalls.Load() != 0 {
			t.Fatalf("V-P1-04 REGRESSION: proxy dispatched after Gate.Close(): status=%d upstreamCalls=%d", status, upstreamCalls.Load())
		}
	})

	t.Run("CallerCancelDuringApprovalAuditBlocksSubsequentRetry", func(t *testing.T) {
		var upstreamCalls atomic.Int32
		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			upstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
			}, nil
		})
		st, _ := policy.OpenState("")
		auditLog, _ := audit.Open("")
		epCA, _ := ca.NewEphemeral()
		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var enteredOnce sync.Once
		gate := hitl.NewGate(time.Minute, "hold", nil)
		defer gate.Close()
		gate.SetAuditSink(func(ev string, _ hitl.Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				enteredOnce.Do(func() { close(auditEntered) })
				<-releaseAudit
			}
			return nil
		})
		srv := proxy.New("127.0.0.1:0", proxy.Options{
			CA:                   epCA,
			Engine:               policy.NewEngine(makeCfg(), st),
			Gate:                 gate,
			Audit:                auditLog,
			AllowPrivateUpstream: true,
			UpstreamRoundTripper: rt,
		})
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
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

		reqCtx, reqCancel := context.WithCancel(context.Background())
		req1, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(`{"to":"vendor_new","amount":250}`))
		req1.Header.Set("Content-Type", "application/json")
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			if resp, err := client.Do(req1); err == nil {
				_ = resp.Body.Close()
			}
		}()

		var tkID string
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if p := gate.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		approveDone := make(chan error, 1)
		go func() {
			_, err := gate.Approve(tkID, "ops")
			approveDone <- err
		}()
		<-auditEntered

		// Cancel caller 1 mid-audit, wait briefly so server observes cancellation, then release audit!
		reqCancel()
		<-done1
		time.Sleep(40 * time.Millisecond)
		close(releaseAudit)
		<-approveDone

		// Subsequent identical-intent request MUST NOT silently succeed on the cancelled ticket!
		req2Ctx, req2Cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer req2Cancel()
		req2, _ := http.NewRequestWithContext(req2Ctx, http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(`{"to":"vendor_new","amount":250}`))
		req2.Header.Set("Content-Type", "application/json")
		if resp2, err := client.Do(req2); err == nil {
			_ = resp2.Body.Close()
			if resp2.StatusCode == http.StatusOK {
				t.Fatal("V-P1-04 REGRESSION: subsequent request consumed grant from cancelled hold request!")
			}
		}
		if got := upstreamCalls.Load(); got != 0 {
			t.Fatalf("V-P1-04 REGRESSION: expected 0 upstream calls, got %d", got)
		}
	})
}

// TestRealConnectTLSHoldCancelZeroDelayNeverLeavesOrphanGrant reproduces Codex S-P1-01
// across 40 rounds over a real HTTPS CONNECT/TLS proxy: once the client cancels and the
// server observes request cancellation, releasing APPROVAL_APPROVED audit IMMEDIATELY
// (ZERO sleep!) MUST leave 0 orphan grants — 0/40 subsequent requests may reach upstream.
func TestRealConnectTLSHoldCancelZeroDelayNeverLeavesOrphanGrant(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalMode:  "hold",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000), EscalateAbove: i64(10000)},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	const rounds = 40
	var totalUpstreamCalls atomic.Int32

	for i := 0; i < rounds; i++ {
		st, _ := policy.OpenState("")
		auditLog, _ := audit.Open("")
		epCA, _ := ca.NewEphemeral()

		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var enteredOnce sync.Once
		serverCanceled := make(chan struct{})
		var cancelOnce sync.Once

		gate := hitl.NewGate(time.Minute, "hold", hitl.NotifierFunc(func(ctx context.Context, _ hitl.Ticket) error {
			// Watch the exact server-side request context inside the CONNECT tunnel!
			context.AfterFunc(ctx, func() {
				cancelOnce.Do(func() { close(serverCanceled) })
			})
			return nil
		}))
		gate.SetAuditSink(func(ev string, _ hitl.Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				enteredOnce.Do(func() { close(auditEntered) })
				<-releaseAudit
			}
			return nil
		})

		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			totalUpstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
			}, nil
		})

		srv := proxy.New("127.0.0.1:0", proxy.Options{
			CA:                   epCA,
			Engine:               policy.NewEngine(cfg, st),
			Gate:                 gate,
			Audit:                auditLog,
			AllowPrivateUpstream: true,
			UpstreamRoundTripper: rt,
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("round %d listen: %v", i, err)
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

		payload := `{"to":"vendor_new","amount":` + strconv.Itoa(250+i) + `}`
		req1Ctx, req1Cancel := context.WithCancel(context.Background())
		req1, _ := http.NewRequestWithContext(req1Ctx, http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
		req1.Header.Set("Content-Type", "application/json")
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			if resp, err := client.Do(req1); err == nil {
				_ = resp.Body.Close()
			}
		}()

		var tkID string
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if p := gate.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(time.Millisecond)
		}
		if tkID == "" {
			req1Cancel()
			_ = srv.Shutdown(context.Background())
			gate.Close()
			t.Fatalf("round %d: pending ticket not created", i)
		}

		approveDone := make(chan error, 1)
		go func() {
			_, err := gate.Approve(tkID, "ops")
			approveDone <- err
		}()
		<-auditEntered

		// Cancel client over real CONNECT/TLS, wait ONLY for server-side ctx cancel,
		// and IMMEDIATELY release APPROVAL_APPROVED audit with ZERO delay!
		req1Cancel()
		select {
		case <-serverCanceled:
		case <-time.After(2 * time.Second):
			close(releaseAudit)
			_ = srv.Shutdown(context.Background())
			gate.Close()
			t.Fatalf("round %d: server did not observe client TLS cancel", i)
		}
		close(releaseAudit)
		<-approveDone
		<-done1

		// Send subsequent identical-intent request -> MUST NOT receive HTTP 200 or reach upstream!
		req2Ctx, req2Cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		req2, _ := http.NewRequestWithContext(req2Ctx, http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
		req2.Header.Set("Content-Type", "application/json")
		if resp2, err := client.Do(req2); err == nil {
			_ = resp2.Body.Close()
			if resp2.StatusCode == http.StatusOK {
				req2Cancel()
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("S-P1-01 REGRESSION (round %d): subsequent request got HTTP 200 using cancelled hold grant!", i)
			}
		}
		req2Cancel()
		client.CloseIdleConnections()
		_ = srv.Shutdown(context.Background())
		gate.Close()
	}

	if got := totalUpstreamCalls.Load(); got != 0 {
		t.Fatalf("S-P1-01 REGRESSION: expected 0 unauthorized upstream calls across %d real CONNECT/TLS cancel rounds, got %d", rounds, got)
	}
}

// TestProxyExplicitApprovalIDAndSecondaryCannotConsumeCancelledHoldGrant verifies
// S-P1-01 through the real HTTP proxy pipeline: after a hold primary request cancels,
// neither an explicit X-WireFuse-Approval-ID request nor a concurrent secondary hold
// waiter may reach the upstream.
func TestProxyExplicitApprovalIDAndSecondaryCannotConsumeCancelledHoldGrant(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalMode:  "hold",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000), EscalateAbove: i64(10000)},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	const rounds = 20
	var totalUpstreamCalls atomic.Int32
	for i := 0; i < rounds; i++ {
		st, _ := policy.OpenState("")
		auditLog, _ := audit.Open("")
		epCA, _ := ca.NewEphemeral()

		auditEntered := make(chan struct{})
		releaseAudit := make(chan struct{})
		var enteredOnce sync.Once
		serverCanceled := make(chan struct{})
		var cancelOnce sync.Once

		gate := hitl.NewGate(time.Minute, "hold", hitl.NotifierFunc(func(ctx context.Context, _ hitl.Ticket) error {
			context.AfterFunc(ctx, func() {
				cancelOnce.Do(func() { close(serverCanceled) })
			})
			return nil
		}))
		gate.SetAuditSink(func(ev string, _ hitl.Ticket) error {
			if ev == "APPROVAL_APPROVED" {
				enteredOnce.Do(func() { close(auditEntered) })
				<-releaseAudit
			}
			return nil
		})

		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			totalUpstreamCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
			}, nil
		})

		srv := proxy.New("127.0.0.1:0", proxy.Options{
			CA:                   epCA,
			Engine:               policy.NewEngine(cfg, st),
			Gate:                 gate,
			Audit:                auditLog,
			AllowPrivateUpstream: true,
			UpstreamRoundTripper: rt,
		})
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("round %d listen: %v", i, err)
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

		payload := `{"to":"vendor_new","amount":` + strconv.Itoa(400+i) + `}`
		req1Ctx, req1Cancel := context.WithCancel(context.Background())
		req1, _ := http.NewRequestWithContext(req1Ctx, http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
		req1.Header.Set("Content-Type", "application/json")
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			if resp, err := client.Do(req1); err == nil {
				_ = resp.Body.Close()
			}
		}()

		var tkID string
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if p := gate.ListPending(); len(p) == 1 {
				tkID = p[0].ID
				break
			}
			time.Sleep(time.Millisecond)
		}
		if tkID == "" {
			req1Cancel()
			_ = srv.Shutdown(context.Background())
			gate.Close()
			t.Fatalf("round %d: pending ticket not created", i)
		}

		// Secondary live caller joins the exact same pending hold ticket via explicit X-WireFuse-Approval-ID.
		req2, _ := http.NewRequest(http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Set(hitl.ApprovalHeader, tkID)
		secStatus := make(chan int, 1)
		go func() {
			resp, err := client.Do(req2)
			if err != nil {
				secStatus <- -1
				return
			}
			_ = resp.Body.Close()
			secStatus <- resp.StatusCode
		}()
		time.Sleep(15 * time.Millisecond)

		approveDone := make(chan error, 1)
		go func() {
			_, err := gate.Approve(tkID, "ops")
			approveDone <- err
		}()
		<-auditEntered

		req1Cancel()
		<-serverCanceled
		close(releaseAudit)
		<-approveDone
		<-done1

		st2 := <-secStatus
		if st2 == http.StatusOK {
			client.CloseIdleConnections()
			_ = srv.Shutdown(context.Background())
			gate.Close()
			t.Fatalf("S-P1-01 REGRESSION (round %d): secondary hold waiter got HTTP 200 after primary cancelled!", i)
		}

		// Third request carrying explicit X-WireFuse-Approval-ID MUST also be rejected!
		req3, _ := http.NewRequest(http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
		req3.Header.Set("Content-Type", "application/json")
		req3.Header.Set(hitl.ApprovalHeader, tkID)
		resp3, err := client.Do(req3)
		if err != nil {
			client.CloseIdleConnections()
			_ = srv.Shutdown(context.Background())
			gate.Close()
			t.Fatalf("round %d req3: %v", i, err)
		}
		_ = resp3.Body.Close()
		if resp3.StatusCode == http.StatusOK {
			client.CloseIdleConnections()
			_ = srv.Shutdown(context.Background())
			gate.Close()
			t.Fatalf("S-P1-01 REGRESSION (round %d): explicit ApprovalID request got HTTP 200 on cancelled hold ticket!", i)
		}

		client.CloseIdleConnections()
		_ = srv.Shutdown(context.Background())
		gate.Close()
	}

	if got := totalUpstreamCalls.Load(); got != 0 {
		t.Fatalf("S-P1-01 REGRESSION: expected 0 upstream calls across %d multi-waiter proxy rounds, got %d", rounds, got)
	}
}

// TestProxyRealTLSPostPublishHoldCancelAndHijackDefense formalizes the cross-component
// real HTTPS CONNECT/TLS post-publish regression test:
//  1. When StatusApproved is already published (not yet consumed) and the primary
//     hold client cancels over real CONNECT/TLS, an explicit X-WireFuse-Approval-ID
//     caller is rejected, the ticket is atomically revoked to StatusCancelled with
//     strictly one APPROVAL_CANCELLED record verified in the file-backed SHA-256
//     audit chain, and zero upstream calls occur.
//  2. While the primary hold client stays alive after StatusApproved is published,
//     an unregistered external caller carrying X-WireFuse-Approval-ID cannot hijack
//     the hold grant; once released, the legitimate primary consumes it cleanly.
func TestProxyRealTLSPostPublishHoldCancelAndHijackDefense(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	port443 := 443
	cfg := &policy.Config{
		Version: 1,
		Defaults: policy.DefaultsConfig{
			UnmatchedHost: "deny",
			ApprovalTTL:   "1m",
			ApprovalMode:  "hold",
		},
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				Port:       &port443,
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract: &policy.ExtractConfig{
					Format:      "json",
					Amount:      "amount",
					AmountScale: 100,
					Payee:       "to",
				},
				Rules: policy.GuardrailRules{
					AutoAllowMax:  i64(10000),
					EscalateAbove: i64(10000),
					HardDenyAbove: i64(5000000),
				},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("cfg: %v", err)
	}

	const rounds = 10

	t.Run("PostPublishPrimaryCancelRevokesAndBlocksExplicitID", func(t *testing.T) {
		for i := 0; i < rounds; i++ {
			tmpDir := t.TempDir()
			auditPath := tmpDir + "/audit.jsonl"
			st, err := policy.OpenState(tmpDir + "/state.json")
			if err != nil {
				t.Fatalf("round %d OpenState: %v", i, err)
			}
			auditLog, err := audit.Open(auditPath)
			if err != nil {
				_ = st.Close()
				t.Fatalf("round %d audit.Open: %v", i, err)
			}
			epCA, err := ca.NewEphemeral()
			if err != nil {
				_ = auditLog.Close()
				_ = st.Close()
				t.Fatalf("round %d NewEphemeral: %v", i, err)
			}

			notifyEntered := make(chan struct{})
			releaseNotify := make(chan struct{})
			serverCanceled := make(chan struct{})
			var notifyOnce, cancelOnce sync.Once
			var cancelAuditCount, cancelListenerCount atomic.Int32
			var upstreamCalls atomic.Int32

			gate := hitl.NewGate(time.Minute, "hold", hitl.NotifierFunc(func(ctx context.Context, _ hitl.Ticket) error {
				context.AfterFunc(ctx, func() {
					cancelOnce.Do(func() { close(serverCanceled) })
				})
				notifyOnce.Do(func() { close(notifyEntered) })
				<-releaseNotify
				return nil
			}))
			gate.SetAuditSink(func(ev string, tk hitl.Ticket) error {
				if ev == "APPROVAL_CANCELLED" {
					cancelAuditCount.Add(1)
				}
				_, aerr := auditLog.Record(audit.Event{
					RequestID:  tk.RequestID,
					EventType:  ev,
					Service:    tk.Service,
					Method:     tk.Method,
					Host:       tk.Host,
					Path:       tk.Path,
					IntentHash: tk.IntentHash,
					ApprovalID: tk.ID,
					Decision:   string(tk.Status),
				})
				return aerr
			})
			gate.AddDecisionListener(func(tk hitl.Ticket) {
				if tk.Status == hitl.StatusCancelled {
					cancelListenerCount.Add(1)
				}
			})

			rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
				}, nil
			})

			srv := proxy.New("127.0.0.1:0", proxy.Options{
				CA:                   epCA,
				Engine:               policy.NewEngine(cfg, st),
				Gate:                 gate,
				Audit:                auditLog,
				AllowPrivateUpstream: true,
				UpstreamRoundTripper: rt,
			})
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("round %d listen: %v", i, err)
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

			payload := `{"to":"vendor_new","amount":` + strconv.Itoa(500+i) + `}`
			req1Ctx, req1Cancel := context.WithCancel(context.Background())
			req1, _ := http.NewRequestWithContext(req1Ctx, http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
			req1.Header.Set("Content-Type", "application/json")
			done1 := make(chan struct{})
			go func() {
				defer close(done1)
				if resp, err := client.Do(req1); err == nil {
					_ = resp.Body.Close()
				}
			}()

			<-notifyEntered
			pending := gate.ListPending()
			if len(pending) != 1 {
				req1Cancel()
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d: expected 1 pending ticket, got %d", i, len(pending))
			}
			tkID := pending[0].ID

			// Publish StatusApproved while primary is alive and parked before consumption.
			if _, err := gate.Approve(tkID, "ops-post-publish"); err != nil {
				req1Cancel()
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d Approve: %v", i, err)
			}

			// Cancel primary AFTER StatusApproved is published and BEFORE consumption.
			req1Cancel()
			<-serverCanceled

			snap, ok := gate.Peek(tkID)
			if !ok || snap.Status != hitl.StatusApproved || snap.ConsumedAt != nil {
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d: expected post-publish unconsumed Approved ticket before explicit caller, got ok=%v status=%s consumed=%v", i, ok, snap.Status, snap.ConsumedAt)
			}

			// Explicit ApprovalID caller arriving over real CONNECT/TLS must trigger revocation and NOT get 200.
			req2, _ := http.NewRequest(http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
			req2.Header.Set("Content-Type", "application/json")
			req2.Header.Set(hitl.ApprovalHeader, tkID)
			resp2, err := client.Do(req2)
			if err != nil {
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d req2: %v", i, err)
			}
			_ = resp2.Body.Close()
			if resp2.StatusCode == http.StatusOK {
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d: explicit ApprovalID caller got HTTP 200 after post-publish primary cancel!", i)
			}

			close(releaseNotify)
			<-done1

			finalSnap, ok := gate.Peek(tkID)
			if !ok || finalSnap.Status != hitl.StatusCancelled || finalSnap.ConsumedByRequestID != "" || finalSnap.ConsumedAt != nil {
				t.Fatalf("round %d: expected clean Cancelled ticket, got ok=%v status=%s consumedBy=%q consumedAt=%v", i, ok, finalSnap.Status, finalSnap.ConsumedByRequestID, finalSnap.ConsumedAt)
			}
			if got := upstreamCalls.Load(); got != 0 {
				t.Fatalf("round %d: expected 0 upstream calls, got %d", i, got)
			}
			if got := cancelAuditCount.Load(); got != 1 {
				t.Fatalf("round %d: expected strictly 1 APPROVAL_CANCELLED audit event, got %d", i, got)
			}
			if got := cancelListenerCount.Load(); got != 1 {
				t.Fatalf("round %d: expected strictly 1 StatusCancelled listener event, got %d", i, got)
			}

			client.CloseIdleConnections()
			_ = srv.Shutdown(context.Background())
			gate.Close()
			_ = st.Close()
			_ = auditLog.Close()

			if rep, err := audit.VerifyFile(auditPath); err != nil {
				t.Fatalf("round %d audit.VerifyFile failed: %v", i, err)
			} else if rep.Count < 3 {
				t.Fatalf("round %d expected >= 3 audit chain records (created/approved/cancelled), got %d", i, rep.Count)
			}
		}
	})

	t.Run("LivePrimaryNotHijackedByExternalExplicitID", func(t *testing.T) {
		for i := 0; i < rounds; i++ {
			st, _ := policy.OpenState("")
			auditLog, _ := audit.Open("")
			epCA, _ := ca.NewEphemeral()

			notifyEntered := make(chan struct{})
			releaseNotify := make(chan struct{})
			var notifyOnce sync.Once
			var upstreamCalls atomic.Int32

			gate := hitl.NewGate(time.Minute, "hold", hitl.NotifierFunc(func(_ context.Context, _ hitl.Ticket) error {
				notifyOnce.Do(func() { close(notifyEntered) })
				<-releaseNotify
				return nil
			}))

			rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				upstreamCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"status":"SETTLED"}`)),
				}, nil
			})

			srv := proxy.New("127.0.0.1:0", proxy.Options{
				CA:                   epCA,
				Engine:               policy.NewEngine(cfg, st),
				Gate:                 gate,
				Audit:                auditLog,
				AllowPrivateUpstream: true,
				UpstreamRoundTripper: rt,
			})
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("round %d listen: %v", i, err)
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

			payload := `{"to":"vendor_new","amount":` + strconv.Itoa(700+i) + `}`
			req1, _ := http.NewRequest(http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
			req1.Header.Set("Content-Type", "application/json")
			status1Ch := make(chan int, 1)
			go func() {
				resp, err := client.Do(req1)
				if err != nil {
					status1Ch <- -1
					return
				}
				_ = resp.Body.Close()
				status1Ch <- resp.StatusCode
			}()

			<-notifyEntered
			tkID := gate.ListPending()[0].ID
			if _, err := gate.Approve(tkID, "ops-live"); err != nil {
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d Approve: %v", i, err)
			}

			// External late caller with explicit ApprovalID cannot hijack the live primary's hold grant.
			reqHijack, _ := http.NewRequest(http.MethodPost, "https://api.bank.test/v1/transfer", strings.NewReader(payload))
			reqHijack.Header.Set("Content-Type", "application/json")
			reqHijack.Header.Set(hitl.ApprovalHeader, tkID)
			respHijack, err := client.Do(reqHijack)
			if err != nil {
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d hijack req: %v", i, err)
			}
			_ = respHijack.Body.Close()
			if respHijack.StatusCode == http.StatusOK {
				close(releaseNotify)
				_ = srv.Shutdown(context.Background())
				gate.Close()
				t.Fatalf("round %d: external explicit ApprovalID hijacked live hold grant!", i)
			}

			// Release primary -> primary consumes its own grant cleanly and receives HTTP 200.
			close(releaseNotify)
			if st1 := <-status1Ch; st1 != http.StatusOK {
				t.Fatalf("round %d: expected live primary to get HTTP 200, got %d", i, st1)
			}
			if got := upstreamCalls.Load(); got != 1 {
				t.Fatalf("round %d: expected exactly 1 upstream call, got %d", i, got)
			}

			client.CloseIdleConnections()
			_ = srv.Shutdown(context.Background())
			gate.Close()
		}
	})
}
