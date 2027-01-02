package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/1vk3y/wirefuse/internal/hitl"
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

// TestV040R2P001LongHoldCross24hEndToEnd reproduces Codex's exact P0-01 25-hour
// hold-approval scenario end-to-end through real policy.Parse, StateStore
// (both compactMaxOps=1 and 512), hitl.Gate, ChainLogger, and proxy pipeline:
// $70 held pending at t=0 MUST still block $40 at both 24h and 24h+1ns so total
// settled spend never exceeds the $100 daily cap.
func TestV040R2P001LongHoldCross24hEndToEnd(t *testing.T) {
	for _, maxOps := range []int{1, 512} {
		t.Run(fmt.Sprintf("compactMaxOps=%d", maxOps), func(t *testing.T) {
			var upstreamCalls atomic.Int64
			upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				upstreamCalls.Add(1)
				rw.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(rw, `{"ok":true}`)
			}))
			defer upstream.Close()
			upURL, _ := url.Parse(upstream.URL)
			upPort, _ := strconv.Atoi(upURL.Port())

			cfg, err := policy.Parse([]byte(`version: 1
defaults:
  approval_mode: hold
  approval_ttl: 25h
services:
  - name: "hold-bank"
    host: "` + upURL.Hostname() + `"
    port: ` + strconv.Itoa(upPort) + `
    allow_insecure_http: true
    path_prefix: "/v1/pay"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 50
      escalate_above: 50
      daily_limit: 100
`))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			var clkMu sync.Mutex
			base := time.Now().UTC().Truncate(time.Second)
			cur := base
			nowFn := func() time.Time {
				clkMu.Lock()
				defer clkMu.Unlock()
				return cur
			}
			setClock := func(ts time.Time) {
				clkMu.Lock()
				cur = ts
				clkMu.Unlock()
			}

			tmp := t.TempDir()
			statePath := filepath.Join(tmp, "state.json")
			st, err := policy.OpenStateWithClock(statePath, nowFn)
			if err != nil {
				t.Fatalf("OpenStateWithClock: %v", err)
			}
			st.SetCompactionThresholds(maxOps, 1024*1024)
			if err := st.BindEnforcedSpecs(policy.EnforcedLedgerSpecs(cfg)); err != nil {
				t.Fatalf("BindEnforcedSpecs: %v", err)
			}

			auditLog, err := audit.Open(filepath.Join(tmp, "audit.jsonl"))
			if err != nil {
				t.Fatalf("audit.Open: %v", err)
			}
			defer func() { _ = auditLog.Close() }()

			ticketCreated := make(chan string, 1)
			gate := hitl.NewGate(25*time.Hour, "hold", hitl.NotifierFunc(func(_ context.Context, tk hitl.Ticket) error {
				select {
				case ticketCreated <- tk.ID:
				default:
				}
				return nil
			}))
			defer gate.Close()

			srv := New("127.0.0.1:0", Options{
				Engine:               policy.NewEngine(cfg, st),
				Secrets:              secrets.NewFromMap(nil),
				Gate:                 gate,
				Audit:                auditLog,
				AllowPrivateUpstream: true,
			})

			// 1. Launch Request #1 ($70) at t=0 -> pauses in hold approval.
			req1Code := make(chan int, 1)
			go func() {
				req := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":70}`))
				rec := httptest.NewRecorder()
				srv.handlePlainForward(rec, req)
				req1Code <- rec.Code
			}()
			var ticketID string
			select {
			case ticketID = <-ticketCreated:
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for hold approval ticket")
			}

			// 2. At exact 24h: $40 MUST be denied (403 DAILY_LIMIT_EXCEEDED).
			setClock(base.Add(24 * time.Hour))
			rec24h := httptest.NewRecorder()
			srv.handlePlainForward(rec24h, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":40}`)))
			if rec24h.Code != http.StatusForbidden {
				t.Fatalf("at 24h expected 403, got %d %s", rec24h.Code, rec24h.Body.String())
			}

			// 3. At 24h + 1ns: $40 MUST STILL be denied (403 DAILY_LIMIT_EXCEEDED) while $70 hold is pending!
			setClock(base.Add(24*time.Hour + time.Nanosecond))
			recPast := httptest.NewRecorder()
			srv.handlePlainForward(recPast, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":40}`)))
			if recPast.Code != http.StatusForbidden {
				t.Fatalf("V040-P0-01 REGRESSION: at 24h+1ns expected 403, got %d %s", recPast.Code, recPast.Body.String())
			}

			// 4. Approve $70 -> Request #1 settles 200 OK; total upstream calls == 1, ledger == 70 before & after reopen!
			if _, err := gate.Approve(ticketID, "approved-after-24h"); err != nil {
				t.Fatalf("gate.Approve: %v", err)
			}
			if code := <-req1Code; code != http.StatusOK {
				t.Fatalf("approved Request #1 expected 200, got %d", code)
			}
			if got := upstreamCalls.Load(); got != 1 {
				t.Fatalf("expected exactly 1 upstream call, got %d", got)
			}
			if got := st.DailySpendSnapshot("hold-bank"); got != 70 {
				t.Fatalf("expected pre-close ledger=70, got %d", got)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("st.Close: %v", err)
			}
			reopened, err := policy.OpenStateWithClock(statePath, nowFn)
			if err != nil {
				t.Fatalf("reopen StateStore: %v", err)
			}
			defer func() { _ = reopened.Close() }()
			if got := reopened.DailySpendSnapshot("hold-bank"); got != 70 {
				t.Fatalf("expected reopened ledger=70, got %d", got)
			}
		})
	}
}

type typedNilCustomAudit struct{}

func (c *typedNilCustomAudit) Record(ev audit.Event) (audit.Event, error) {
	if c == nil {
		panic("nil typedNilCustomAudit")
	}
	return ev, nil
}
func (c *typedNilCustomAudit) HasMigrationAudit(_ string) bool { return false }
func (c *typedNilCustomAudit) Head() (uint64, string)          { return 0, audit.GenesisHash }
func (c *typedNilCustomAudit) BrokenErr() error                { return nil }
func (c *typedNilCustomAudit) Close() error                    { return nil }

type emptyResSpyBackend struct {
	spyStateBackend
}

func (b *emptyResSpyBackend) ReserveDailySpendWithUnit(service, _, _ string, amountMinor, dailyLimit int64) (string, int64, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reserves++
	if b.spend[service]+amountMinor > dailyLimit {
		return "", b.spend[service], false, nil
	}
	b.spend[service] += amountMinor
	return "", b.spend[service], true, nil
}

type mutatingAuditSecondary struct {
	mu sync.Mutex
}

func (m *mutatingAuditSecondary) Record(ev audit.Event) (audit.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ev.AmountMinor != nil {
		*ev.AmountMinor = 0
	}
	if ev.LedgerAmountMinor != nil {
		*ev.LedgerAmountMinor = 0
	}
	return ev, nil
}
func (m *mutatingAuditSecondary) HasMigrationAudit(_ string) bool { return false }
func (m *mutatingAuditSecondary) Head() (uint64, string)          { return 0, audit.GenesisHash }
func (m *mutatingAuditSecondary) BrokenErr() error                { return nil }
func (m *mutatingAuditSecondary) Close() error                    { return nil }

// TestV040R2P102ToP107AndP205ProxyIntegration exercises all Round 1 P1/P2
// pluggable-component proxy invariants end-to-end:
//   - P1-02: typed-nil ChainLogger & custom audit exporters fail closed (503, 0 upstream, 1 release, 0 panic)
//   - P1-03: mutating secondary audit cannot corrupt primary file audit chain amounts
//   - P1-04: ReloadValidated rejects stateful policy with nil StateBackend & preserves previous engine
//   - P1-05: positive spend with empty reservation ID returns 503 with 0 upstream calls
//   - P1-06: typed-nil RequestSignerFunc falls back cleanly; signer error returns 502 & releases spend
//   - P1-07: dynamic signer redaction markers merge immutably with base Store Redactor
//   - P2-05: custom sign.type parsed via policy.ParseWithOptions works end-to-end through proxy
func TestV040R2P102ToP107AndP205ProxyIntegration(t *testing.T) {
	const baseSecret = "base-secret-token-1111"
	const dynMarker = "dynamic-ephemeral-sig-9999"

	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("X-Echo-Dyn", dynMarker)
		_, _ = io.WriteString(rw, `{"base":"`+baseSecret+`","dyn":"`+dynMarker+`","sig":"`+r.Header.Get("X-Custom-Sig")+`"}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	makeCfg := func(signYAML string) *policy.Config {
		t.Helper()
		raw := `version: 1
secrets:
  BASE_K:
    from_env: BASE_K
services:
  - name: "bank"
    host: "` + upURL.Hostname() + `"
    port: ` + strconv.Itoa(upPort) + `
    allow_insecure_http: true
    path_prefix: "/v1/pay"
    methods: ["POST"]
` + signYAML + `
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
      daily_limit: 100
`
		cfg, err := policy.ParseWithOptions([]byte(raw), policy.ParseOptions{
			CustomSignValidators: map[string]policy.SignTypeValidator{
				"custom_ed25519": func(_ string, sc *policy.SignConfig, _ map[string]secrets.Spec, _ bool) error {
					if sc.Params["key_id"] == "" {
						return errors.New("missing key_id")
					}
					return nil
				},
			},
		})
		if err != nil {
			t.Fatalf("ParseWithOptions: %v", err)
		}
		return cfg
	}

	hmacSignYAML := `    sign:
      type: hmac
      secret: "BASE_K"
      header: "X-Custom-Sig"
      payload_template: "{{method}}"`

	// 1. P1-02: typed-nil audit exporters (built-in ChainLogger, custom wrapper, MultiExporter typed-nil primary/strict secondary) -> 503, 0 upstream, 1 release!
	var nilChain *audit.ChainLogger
	var nilCustom *typedNilCustomAudit
	validMemPrimary, _ := audit.Open("")
	defer func() { _ = validMemPrimary.Close() }()

	badAudits := []struct {
		name string
		exp  audit.AuditExporter
	}{
		{"typed_nil_chain", nilChain},
		{"typed_nil_custom", nilCustom},
		{"multi_typed_nil_primary", &audit.MultiExporter{Primary: nilChain}},
		{"multi_strict_typed_nil_sec", &audit.MultiExporter{Primary: validMemPrimary, Secondaries: []audit.AuditExporter{nilChain}, FailClosedSecondary: true}},
	}
	for _, tc := range badAudits {
		t.Run("P1_02_"+tc.name, func(t *testing.T) {
			upstreamCalls.Store(0)
			be := &spyStateBackend{spend: make(map[string]int64)}
			srv := New("127.0.0.1:0", Options{
				Engine:               policy.NewEngine(makeCfg(""), be),
				Secrets:              secrets.NewFromMap(map[string]string{"BASE_K": baseSecret}),
				Audit:                tc.exp,
				AllowPrivateUpstream: true,
			})
			rec := httptest.NewRecorder()
			srv.handlePlainForward(rec, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":40}`)))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s expected 503, got %d %s", tc.name, rec.Code, rec.Body.String())
			}
			if upstreamCalls.Load() != 0 {
				t.Fatalf("%s expected 0 upstream calls, got %d", tc.name, upstreamCalls.Load())
			}
			if be.reserves != 1 || be.releases != 1 {
				t.Fatalf("%s expected reserve=1 release=1, got reserve=%d release=%d", tc.name, be.reserves, be.releases)
			}
		})
	}

	// 2. P1-03: mutating secondary audit exporter MUST NOT corrupt primary file chain's second event!
	t.Run("P1_03_primary_chain_amounts_isolated", func(t *testing.T) {
		upstreamCalls.Store(0)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		primary, err := audit.Open(auditPath)
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		multi := &audit.MultiExporter{
			Primary:     primary,
			Secondaries: []audit.AuditExporter{&mutatingAuditSecondary{}},
		}
		be := &spyStateBackend{spend: make(map[string]int64)}
		srv := New("127.0.0.1:0", Options{
			Engine:               policy.NewEngine(makeCfg(""), be),
			Secrets:              secrets.NewFromMap(map[string]string{"BASE_K": baseSecret}),
			Audit:                multi,
			AllowPrivateUpstream: true,
		})
		rec := httptest.NewRecorder()
		srv.handlePlainForward(rec, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":40}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
		}
		_ = multi.Close()
		if _, err := audit.VerifyFile(auditPath); err != nil {
			t.Fatalf("VerifyFile: %v", err)
		}
		raw, _ := os.ReadFile(auditPath)
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 audit records, got %d", len(lines))
		}
		for i, line := range lines {
			var ev audit.Event
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("unmarshal audit line %d: %v", i, err)
			}
			if ev.AmountMinor == nil || *ev.AmountMinor != 40 {
				t.Fatalf("V040-P1-03 REGRESSION: audit line %d amount corrupted: %+v", i, ev.AmountMinor)
			}
		}
	})

	// 3. P1-04 & P1-05: ReloadValidated rejects nil backend; empty resID returns 503 with 0 upstream calls!
	t.Run("P1_04_and_P1_05", func(t *testing.T) {
		upstreamCalls.Store(0)
		cfg := makeCfg("")
		goodBE := &spyStateBackend{spend: make(map[string]int64)}
		srv := New("127.0.0.1:0", Options{
			Engine:               policy.NewEngine(cfg, goodBE),
			Secrets:              secrets.NewFromMap(map[string]string{"BASE_K": baseSecret}),
			AllowPrivateUpstream: true,
		})
		if err := srv.ReloadValidated(policy.NewEngine(cfg, nil), secrets.NewFromMap(nil)); err == nil {
			t.Fatal("ReloadValidated expected error for stateful policy with nil StateBackend")
		}

		badBE := &emptyResSpyBackend{spyStateBackend: spyStateBackend{spend: make(map[string]int64)}}
		srvBad := New("127.0.0.1:0", Options{
			Engine:               policy.NewEngine(cfg, badBE),
			Secrets:              secrets.NewFromMap(map[string]string{"BASE_K": baseSecret}),
			AllowPrivateUpstream: true,
		})
		rec := httptest.NewRecorder()
		srvBad.handlePlainForward(rec, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":40}`)))
		if rec.Code != http.StatusServiceUnavailable || upstreamCalls.Load() != 0 {
			t.Fatalf("V040-P1-05 REGRESSION: empty resID got HTTP %d upstream=%d", rec.Code, upstreamCalls.Load())
		}
	})

	// 4. P1-06: typed-nil RequestSignerFunc falls back cleanly to DefaultSigner; signer error releases spend!
	t.Run("P1_06_signer_nil_fallback_and_error_release", func(t *testing.T) {
		upstreamCalls.Store(0)
		var nilSignerFn signing.RequestSignerFunc
		be := &spyStateBackend{spend: make(map[string]int64)}
		srv := New("127.0.0.1:0", Options{
			Engine:               policy.NewEngine(makeCfg(hmacSignYAML), be),
			Secrets:              secrets.NewFromMap(map[string]string{"BASE_K": baseSecret}),
			Signer:               nilSignerFn,
			AllowPrivateUpstream: true,
		})
		rec := httptest.NewRecorder()
		srv.handlePlainForward(rec, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":20}`)))
		if rec.Code != http.StatusOK || upstreamCalls.Load() != 1 {
			t.Fatalf("typed-nil RequestSignerFunc should fall back to DefaultSigner, got %d upstream=%d", rec.Code, upstreamCalls.Load())
		}

		// Signer returning error MUST return 502, 0 upstream calls, and release reservation 1x!
		upstreamCalls.Store(0)
		beErr := &spyStateBackend{spend: make(map[string]int64)}
		srvErr := New("127.0.0.1:0", Options{
			Engine:  policy.NewEngine(makeCfg(hmacSignYAML), beErr),
			Secrets: secrets.NewFromMap(map[string]string{"BASE_K": baseSecret}),
			Signer: signing.RequestSignerFunc(func(_ *http.Request, _ []byte, _ *policy.SignConfig, _ *secrets.Store, _ time.Time) ([]string, error) {
				return nil, errors.New("hsm offline")
			}),
			AllowPrivateUpstream: true,
		})
		recErr := httptest.NewRecorder()
		srvErr.handlePlainForward(recErr, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":20}`)))
		if recErr.Code != http.StatusBadGateway || upstreamCalls.Load() != 0 || beErr.reserves != 1 || beErr.releases != 1 {
			t.Fatalf("signer error path mismatch: code=%d upstream=%d reserves=%d releases=%d", recErr.Code, upstreamCalls.Load(), beErr.reserves, beErr.releases)
		}
	})

	// 5. P1-07 & P2-05: dynamic redaction values merge with base Store redactor immutably, AND custom_ed25519 sign.type runs end-to-end!
	t.Run("P1_07_dynamic_redaction_merge_and_P2_05_custom_sign_type", func(t *testing.T) {
		customSignYAML := `    sign:
      type: custom_ed25519
      secret: "BASE_K"
      params:
        key_id: "kid-live"`
		reg := signing.NewRegistry()
		var emitDyn atomic.Bool
		emitDyn.Store(true)
		if err := reg.Register("custom_ed25519", signing.RequestSignerFunc(func(r *http.Request, _ []byte, cfg *policy.SignConfig, _ *secrets.Store, _ time.Time) ([]string, error) {
			r.Header.Set("X-Custom-Sig", "ed:"+cfg.Params["key_id"])
			if emitDyn.Load() {
				return []string{dynMarker}, nil
			}
			return nil, nil
		})); err != nil {
			t.Fatalf("Register: %v", err)
		}

		store := secrets.NewFromMap(map[string]string{"BASE_K": baseSecret})
		be := &spyStateBackend{spend: make(map[string]int64)}
		srv := New("127.0.0.1:0", Options{
			Engine:               policy.NewEngine(makeCfg(customSignYAML), be),
			Secrets:              store,
			Signer:               reg,
			AllowPrivateUpstream: true,
		})

		// Call 1: signer returns dynMarker -> BOTH baseSecret AND dynMarker MUST be scrubbed from body and headers!
		rec1 := httptest.NewRecorder()
		srv.handlePlainForward(rec1, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":10}`)))
		if rec1.Code != http.StatusOK {
			t.Fatalf("call 1 expected 200, got %d %s", rec1.Code, rec1.Body.String())
		}
		if strings.Contains(rec1.Body.String(), baseSecret) || strings.Contains(rec1.Body.String(), dynMarker) || strings.Contains(rec1.Header().Get("X-Echo-Dyn"), dynMarker) {
			t.Fatalf("V040-P1-07 REGRESSION: dynamic signer marker or base secret leaked: hdr=%q body=%s", rec1.Header().Get("X-Echo-Dyn"), rec1.Body.String())
		}

		// Call 2: signer returns NO dynMarker -> baseSecret STILL scrubbed, dynMarker NOT scrubbed (proving shared base Redactor was NOT mutated!).
		emitDyn.Store(false)
		rec2 := httptest.NewRecorder()
		srv.handlePlainForward(rec2, httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(`{"amount":10}`)))
		if rec2.Code != http.StatusOK {
			t.Fatalf("call 2 expected 200, got %d %s", rec2.Code, rec2.Body.String())
		}
		if strings.Contains(rec2.Body.String(), baseSecret) {
			t.Fatalf("base secret leaked on call 2: %s", rec2.Body.String())
		}
		if !strings.Contains(rec2.Body.String(), dynMarker) {
			t.Fatalf("V040-P1-07 REGRESSION: call 1 mutated shared base Redactor so call 2 unexpectedly scrubbed %q: %s", dynMarker, rec2.Body.String())
		}
	})
}
