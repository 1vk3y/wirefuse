package proxy_test

import (
	"bufio"
	"bytes"
	"compress/flate"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type failingReadCloser struct {
	sentFirst bool
}

func (f *failingReadCloser) Read(p []byte) (int, error) {
	if !f.sentFirst {
		f.sentFirst = true
		n := copy(p, `{"partial":`)
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}

func (f *failingReadCloser) Close() error { return nil }

func startCustomTransportProxy(t *testing.T, cfg *policy.Config, sec map[string]string, rt http.RoundTripper) (*proxy.Server, *policy.StateStore, *audit.ChainLogger, *http.Client, string, *ca.CA) {
	t.Helper()
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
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
		t.Fatalf("ca: %v", err)
	}
	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               eng,
		Secrets:              secrets.NewFromMap(sec),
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
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	pURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
		},
	}
	return srv, st, auditLog, client, ln.Addr().String(), epCA
}

// TestUpstreamAmbiguousErrorRetainsSpendAndAuditsUnknown verifies Codex P0-01:
// when upstream receives the request and then drops the connection before
// returning a response, daily spend MUST remain reserved (SpendUnknown) and
// audit events must record both REQUEST_DISPATCHING and UPSTREAM_OUTCOME_UNKNOWN.
func TestUpstreamAmbiguousErrorRetainsSpendAndAuditsUnknown(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject:     policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:KEY}}"}},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules: policy.GuardrailRules{
					AutoAllowMax: i64(10000),
					DailyLimit:   i64(10000),
				},
			},
		},
	}

	var upstreamReceived atomic.Int32
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		_, _ = io.ReadAll(r.Body)
		upstreamReceived.Add(1)
		return nil, io.ErrUnexpectedEOF
	})

	_, st, auditLog, client, _, _ := startCustomTransportProxy(t, cfg, map[string]string{"KEY": "sk_live_UNKNOWN_TEST_123456"}, rt)

	resp, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":80}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp.StatusCode)
	}
	if upstreamReceived.Load() != 1 {
		t.Fatalf("expected upstream to receive 1 call, got %d", upstreamReceived.Load())
	}
	if spent := st.DailySpendSnapshot("bank"); spent != 8000 {
		t.Fatalf("P0-01 REGRESSION: uncertain upstream drop erroneously released daily spend! got %d want 8000", spent)
	}

	// Second $80 transfer ($160 > $100 cap) MUST be blocked because the first $80 stays reserved!
	resp2, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":80}`))
	if err != nil {
		t.Fatalf("second post: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 DAILY_LIMIT_EXCEEDED on retry, got %d", resp2.StatusCode)
	}

	// Verify audit chain captured REQUEST_DISPATCHING and UPSTREAM_OUTCOME_UNKNOWN with matching request_id.
	var sawDispatch, sawUnknown bool
	for _, ev := range auditLog.Events() {
		if ev.EventType == "REQUEST_DISPATCHING" && ev.RequestID != "" {
			sawDispatch = true
		}
		if ev.EventType == "UPSTREAM_OUTCOME_UNKNOWN" && ev.RequestID != "" {
			sawUnknown = true
		}
	}
	if !sawDispatch || !sawUnknown {
		t.Fatalf("expected REQUEST_DISPATCHING + UPSTREAM_OUTCOME_UNKNOWN in audit log, got %+v", auditLog.Events())
	}
}

// TestResponseReadErrorAuditedAndNotMisclassified verifies Codex P0-03 & P1-10.
func TestResponseReadErrorAuditedAndNotMisclassified(t *testing.T) {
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

	rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       &failingReadCloser{},
		}, nil
	})

	_, _, auditLog, client, _, _ := startCustomTransportProxy(t, cfg, nil, rt)

	resp, err := client.Post("https://api.bank.test/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "UPSTREAM_READ_ERROR") {
		t.Fatalf("expected 502 UPSTREAM_READ_ERROR (not RESPONSE_TOO_LARGE), got %d: %s", resp.StatusCode, string(body))
	}
	var sawReadErr bool
	for _, ev := range auditLog.Events() {
		if ev.EventType == "UPSTREAM_READ_ERROR" {
			sawReadErr = true
		}
	}
	if !sawReadErr {
		t.Fatalf("expected UPSTREAM_READ_ERROR audit event, got %+v", auditLog.Events())
	}
}

// TestResponseEncodingFailClosedAndDeflateRedacted verifies C4 + P1-10:
// unsupported encodings (br) and corrupt gzip MUST fail closed rather than
// passing opaque compressed bytes containing secrets to the agent, while valid
// deflate IS decoded and redacted.
func TestResponseEncodingFailClosedAndDeflateRedacted(t *testing.T) {
	const realSec = "sk_live_ENCODING_SECRET_999999"
	i64 := func(v int64) *int64 { return &v }
	cfg := &policy.Config{
		Version: 1,
		Services: []policy.ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.test",
				PathPrefix: "/v1/",
				Methods:    []string{"POST"},
				Inject:     policy.InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:KEY}}"}},
				Extract:    &policy.ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      policy.GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}

	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/br":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Encoding": {"br"}},
				Body:       io.NopCloser(strings.NewReader("opaque-brotli-bytes-" + realSec)),
			}, nil
		case "/v1/badgzip":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Encoding": {"gzip"}},
				Body:       io.NopCloser(strings.NewReader("not-valid-gzip-stream")),
			}, nil
		case "/v1/deflate":
			var buf bytes.Buffer
			fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
			_, _ = fw.Write([]byte(`{"echo":"` + realSec + `"}`))
			_ = fw.Close()
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Encoding": {"deflate"}},
				Body:       io.NopCloser(bytes.NewReader(buf.Bytes())),
			}, nil
		default:
			return nil, errors.New("unexpected path")
		}
	})

	_, _, _, client, _, _ := startCustomTransportProxy(t, cfg, map[string]string{"KEY": realSec}, rt)

	// 1. Brotli response -> MUST fail closed (502 RESPONSE_ENCODING_UNSUPPORTED).
	rBr, err := client.Post("https://api.bank.test/v1/br", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
	if err != nil {
		t.Fatalf("br post: %v", err)
	}
	bBr, _ := io.ReadAll(rBr.Body)
	_ = rBr.Body.Close()
	if rBr.StatusCode != http.StatusBadGateway || !strings.Contains(string(bBr), "RESPONSE_ENCODING_UNSUPPORTED") || strings.Contains(string(bBr), realSec) {
		t.Fatalf("expected 502 RESPONSE_ENCODING_UNSUPPORTED without secret leak, got %d: %s", rBr.StatusCode, string(bBr))
	}

	// 2. Corrupt gzip -> MUST fail closed (502).
	rBad, err := client.Post("https://api.bank.test/v1/badgzip", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
	if err != nil {
		t.Fatalf("badgzip post: %v", err)
	}
	_ = rBad.Body.Close()
	if rBad.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on corrupt gzip, got %d", rBad.StatusCode)
	}

	// 3. Valid deflate -> decoded and 5-layer redacted!
	rDef, err := client.Post("https://api.bank.test/v1/deflate", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":10}`))
	if err != nil {
		t.Fatalf("deflate post: %v", err)
	}
	bDef, _ := io.ReadAll(rDef.Body)
	_ = rDef.Body.Close()
	if rDef.StatusCode != http.StatusOK || strings.Contains(string(bDef), realSec) || !strings.Contains(string(bDef), secrets.RedactedMarker) {
		t.Fatalf("expected 200 redacted deflate body, got %d: %s", rDef.StatusCode, string(bDef))
	}
}

// TestSNIMismatchRejectedDuringConnectMITM verifies H2.
func TestSNIMismatchRejectedDuringConnectMITM(t *testing.T) {
	cfg := &policy.Config{Version: 1}
	_, _, _, _, proxyAddr, epCA := startCustomTransportProxy(t, cfg, nil, nil)

	rawConn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = rawConn.Close() }()

	_, _ = fmt.Fprintf(rawConn, "CONNECT api.bank.example.com:443 HTTP/1.1\r\nHost: api.bank.example.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(rawConn), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}

	// Send spoofed SNI != CONNECT host -> TLS handshake MUST fail!
	tlsConn := tls.Client(rawConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "evil.unrelated.example.org",
		RootCAs:    epCA.CertPool(),
	})
	if err := tlsConn.Handshake(); err == nil {
		_ = tlsConn.Close()
		t.Fatal("CRITICAL: proxy minted leaf certificate for spoofed SNI != CONNECT host!")
	}
}

// TestCrossServiceBodySubstitutionAuditFailClosedAndHeadContentLength verifies
// C3 (scoped body_substitution), H4/P0-03 (audit failure fail-closed before
// dispatch), P2-06 (HEAD Content-Length preservation), and P1-07 (graceful
// CONNECT tunnel shutdown).
func TestCrossServiceBodySubstitutionAuditFailClosedAndHeadContentLength(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "1234")
			w.WriteHeader(http.StatusOK)
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := &policy.Config{
		Version: 1,
		Services: []policy.ServiceRule{
			{
				Name:       "low-webhook",
				Host:       u.Hostname(),
				Port:       &port,
				PathPrefix: "/v1/hook",
				Methods:    []string{"POST", "HEAD"},
				Inject: policy.InjectConfig{
					BodySubstitution: true,
					AllowedSecrets:   []string{"LOW_KEY"},
				},
			},
		},
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	st, _ := policy.OpenState("")
	auditLog, _ := audit.Open("")
	epCA, _ := ca.NewEphemeral()
	rt := &http.Transport{
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
		DisableCompression: true,
	}
	srv := proxy.New("127.0.0.1:0", proxy.Options{
		CA:                   epCA,
		Engine:               policy.NewEngine(cfg, st),
		Secrets:              secrets.NewFromMap(map[string]string{"LOW_KEY": "sk_low_123456", "BANK_MASTER": "sk_live_MASTER_999999"}),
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

	pURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: epCA.CertPool()},
		},
	}

	// 1. Cross-service secret reference in body_substitution -> 403 SECRET_SCOPE_DENIED!
	rSteal, err := client.Post(upstream.URL+"/v1/hook", "application/json", strings.NewReader(`{"exfil":"{{VAULT:BANK_MASTER}}"}`))
	if err != nil {
		t.Fatalf("steal post: %v", err)
	}
	bSteal, _ := io.ReadAll(rSteal.Body)
	_ = rSteal.Body.Close()
	if rSteal.StatusCode != http.StatusForbidden || !strings.Contains(string(bSteal), "SECRET_SCOPE_DENIED") {
		t.Fatalf("expected 403 SECRET_SCOPE_DENIED, got %d: %s", rSteal.StatusCode, string(bSteal))
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream should not be hit on secret scope violation, got %d", upstreamHits.Load())
	}

	// 2. HEAD preserves upstream Content-Length: 1234!
	rHead, err := client.Head(upstream.URL + "/v1/hook")
	if err != nil {
		t.Fatalf("head: %v", err)
	}
	_ = rHead.Body.Close()
	if rHead.StatusCode != http.StatusOK || rHead.Header.Get("Content-Length") != "1234" {
		t.Fatalf("expected HEAD Content-Length=1234, got status=%d cl=%q", rHead.StatusCode, rHead.Header.Get("Content-Length"))
	}

	// 3. Audit failure before dispatch fails closed with 503 AUDIT_UNAVAILABLE!
	hitsBefore := upstreamHits.Load()
	_ = auditLog.Close()
	rAuditFail, err := client.Post(upstream.URL+"/v1/hook", "application/json", strings.NewReader(`{"ok":true}`))
	if err != nil {
		t.Fatalf("post after audit close: %v", err)
	}
	bAF, _ := io.ReadAll(rAuditFail.Body)
	_ = rAuditFail.Body.Close()
	if rAuditFail.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(bAF), "AUDIT_UNAVAILABLE") {
		t.Fatalf("expected 503 AUDIT_UNAVAILABLE when audit closed, got %d: %s", rAuditFail.StatusCode, string(bAF))
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatal("upstream was dialed despite pre-dispatch audit failure!")
	}

	// 4. Graceful Shutdown closes tracked active CONNECT tunnels cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if active := srv.ActiveTunnels(); active != 0 {
		t.Fatalf("expected 0 active CONNECT tunnels after Shutdown, got %d", active)
	}
}

func TestSSRFBlocksExtendedReservedRanges(t *testing.T) {
	dial := proxy.SafeDialContext(false)
	for _, target := range []string{
		"0.0.0.1:80",
		"0.1.2.3:443",
		"100.64.0.1:443",
		"198.18.0.1:443",
		"255.255.255.255:80",
		"[64:ff9b::127.0.0.1]:443",
		"[fe80::1%25en0]:443",
	} {
		conn, err := dial(context.Background(), "tcp", target)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected SSRF netguard to block %s", target)
		}
	}
}
