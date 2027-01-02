package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
	"github.com/1vk3y/wirefuse/internal/signing"
)

type spyStateBackend struct {
	mu         sync.Mutex
	spend      map[string]int64
	reserves   int
	dispatches int
	commits    int
	releases   int
}

func (b *spyStateBackend) CheckAndRecordVelocity(_ string, _ int) (bool, error) { return true, nil }
func (b *spyStateBackend) ReserveDailySpendWithUnit(service, requestID, _ string, amountMinor, dailyLimit int64) (string, int64, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reserves++
	if b.spend[service]+amountMinor > dailyLimit {
		return "", b.spend[service], false, nil
	}
	b.spend[service] += amountMinor
	return "spy-" + requestID, b.spend[service], true, nil
}
func (b *spyStateBackend) MarkDispatched(_, _ string) error {
	b.mu.Lock()
	b.dispatches++
	b.mu.Unlock()
	return nil
}
func (b *spyStateBackend) MarkCommitted(_, _ string) error {
	b.mu.Lock()
	b.commits++
	b.mu.Unlock()
	return nil
}
func (b *spyStateBackend) MarkUnknown(_, _ string) error { return nil }
func (b *spyStateBackend) ReleaseSpend(_, _ string) error {
	b.mu.Lock()
	b.releases++
	b.mu.Unlock()
	return nil
}
func (b *spyStateBackend) CheckSpecsCompatibility(_ map[string]policy.ServiceLedgerSpec, _ map[string]string) error {
	return nil
}
func (b *spyStateBackend) BindEnforcedSpecs(_ map[string]policy.ServiceLedgerSpec) error { return nil }
func (b *spyStateBackend) DailySpendSnapshot(service string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spend[service]
}
func (b *spyStateBackend) ActiveSpendSnapshots() map[string]int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make(map[string]int64, len(b.spend))
	for k, v := range b.spend {
		cp[k] = v
	}
	return cp
}
func (b *spyStateBackend) CheckWritable() error { return nil }
func (b *spyStateBackend) BrokenErr() error     { return nil }
func (b *spyStateBackend) Close() error         { return nil }

type spyAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *spyAuditSink) Record(ev audit.Event) (audit.Event, error) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	return ev, nil
}
func (s *spyAuditSink) HasMigrationAudit(_ string) bool { return false }
func (s *spyAuditSink) Head() (uint64, string)          { return uint64(len(s.events)), audit.GenesisHash }
func (s *spyAuditSink) BrokenErr() error                { return nil }
func (s *spyAuditSink) Close() error                    { return nil }

// TestV040ProxyPluggableBackendsSignerAndAuditExporter verifies all 3 runtime
// proxy extension interfaces (policy.StateBackend, signing.RequestSigner, and
// audit.AuditExporter / MultiExporter) work end-to-end inside proxy.Server,
// including automatic 5-layer response redaction of secrets resolved by custom
// RequestSigners.
func TestV040ProxyPluggableBackendsSignerAndAuditExporter(t *testing.T) {
	const customSecret = "sk_custom_signer_secret_98765"

	var (
		upMu         sync.Mutex
		gotSigHeader string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		gotSigHeader = r.Header.Get("X-Custom-Sig")
		upMu.Unlock()
		// Echo the custom signing secret back in response body to prove WireFuse redacts it!
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"echo":"`+customSecret+`","ok":true}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	cfg, err := policy.Parse([]byte(`version: 1
secrets:
  SIGN_K:
    from_env: SIGN_K
services:
  - name: "ext-bank"
    host: "` + upURL.Hostname() + `"
    port: ` + strconv.Itoa(upPort) + `
    allow_insecure_http: true
    path_prefix: "/v1/pay"
    methods: ["POST"]
    sign:
      type: hmac
      secret: "SIGN_K"
      header: "X-Custom-Sig"
      payload_template: "{{method}}"
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
      daily_limit: 100
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	stateBE := &spyStateBackend{spend: make(map[string]int64)}
	primaryAudit, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer func() { _ = primaryAudit.Close() }()
	secondaryAudit := &spyAuditSink{}
	multiAudit := &audit.MultiExporter{
		Primary:             primaryAudit,
		Secondaries:         []audit.AuditExporter{secondaryAudit},
		FailClosedSecondary: true,
	}

	signerCalls := 0
	customSigner := signing.RequestSignerFunc(func(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, _ time.Time) ([]string, error) {
		signerCalls++
		val, _ := store.Resolve(cfg.Secret)
		req.Header.Set("X-Custom-Sig", "custom-signed:"+string(body))
		return []string{val}, nil
	})

	srv := New("127.0.0.1:0", Options{
		Engine:               policy.NewEngine(cfg, stateBE),
		Secrets:              secrets.NewFromMap(map[string]string{"SIGN_K": customSecret}),
		Audit:                multiAudit,
		Signer:               customSigner,
		AllowPrivateUpstream: true,
	})

	req := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":40}`))
	rec := httptest.NewRecorder()
	srv.handlePlainForward(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), customSecret) {
		t.Fatalf("custom signer secret leaked into response body: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "[REDACTED_BY_WIREFUSE]") {
		t.Fatalf("expected response redaction marker, got %s", rec.Body.String())
	}

	upMu.Lock()
	sig := gotSigHeader
	upMu.Unlock()
	if sig != `custom-signed:{"amount":40}` || signerCalls != 1 {
		t.Fatalf("custom RequestSigner not invoked cleanly: calls=%d header=%q", signerCalls, sig)
	}
	if stateBE.reserves != 1 || stateBE.dispatches != 1 || stateBE.commits != 1 {
		t.Fatalf("custom StateBackend lifecycle mismatch: reserves=%d dispatches=%d commits=%d", stateBE.reserves, stateBE.dispatches, stateBE.commits)
	}
	secondaryAudit.mu.Lock()
	secCount := len(secondaryAudit.events)
	secondaryAudit.mu.Unlock()
	if secCount < 2 {
		t.Fatalf("expected secondary AuditExporter to receive chained events, got %d", secCount)
	}
}
