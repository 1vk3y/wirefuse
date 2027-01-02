package policy

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStrictJSONRejectsDuplicateAndCaseConflictingKeys(t *testing.T) {
	cfg := &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to", Currency: "currency"}

	badPayloads := map[string]string{
		"duplicate_amount":       `{"amount":9999999,"amount":10,"to":"vendor_ok"}`,
		"case_conflicting_amt":   `{"Amount":9999999,"amount":10,"to":"vendor_ok"}`,
		"case_conflicting_payee": `{"to":"vendor_ok","To":"attacker_666","amount":10}`,
		"nested_duplicate":       `{"meta":{"k":1,"K":2},"amount":10,"to":"vendor_ok"}`,
		"non_string_payee":       `{"amount":10,"to":["vendor_ok"]}`,
		"control_char_payee":     "{\"amount\":10,\"to\":\"vendor_ok\\u0000\"}",
		"trailing_garbage":       `{"amount":10,"to":"vendor_ok"}{"extra":1}`,
	}
	for name, body := range badPayloads {
		if _, err := ExtractAndHash("POST", "api.bank.test", "/v1/transfer", "", []byte(body), cfg); err == nil {
			t.Fatalf("case %s: expected strict JSON parser to reject payload %s", name, body)
		}
	}

	// Clean payload yields deterministic canonical JSON body.
	intent, err := ExtractAndHash("POST", "api.bank.test", "/v1/transfer", "", []byte(`{ "to" : "vendor_ok" , "amount" : 50.25 }`), cfg)
	if err != nil {
		t.Fatalf("valid JSON failed: %v", err)
	}
	if string(intent.CanonicalBody) != `{"amount":50.25,"to":"vendor_ok"}` {
		t.Fatalf("unexpected canonical JSON: %s", string(intent.CanonicalBody))
	}
}

func TestFormHPPAndQueryBodyConflictRejected(t *testing.T) {
	cfg := &ExtractConfig{Format: "form", Amount: "amount", AmountScale: 1, Payee: "charge", Currency: "currency"}

	if _, err := ExtractAndHash("POST", "api.stripe.com", "/v1/refunds", "", []byte("charge=ch_1&amount=100&currency=USD&currency=EUR"), cfg); err == nil {
		t.Fatal("expected duplicate form currency parameter to be rejected")
	}
	if _, err := ExtractAndHash("POST", "api.stripe.com", "/v1/refunds", "amount=9999999", []byte("charge=ch_1&amount=100"), cfg); err == nil {
		t.Fatal("expected conflicting query amount alongside body extraction to be rejected")
	}
}

func TestPathTraversalAndSchemePortLocking(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &Config{
		Version: 1,
		Services: []ServiceRule{
			{
				Name:       "bank",
				Host:       "api.bank.example.com",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Inject:     InjectConfig{Headers: map[string]string{"Authorization": "Bearer {{VAULT:KEY}}"}},
				Extract:    &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)

	// Path traversal variants must be denied with PATH_INVALID.
	traversalCases := []struct {
		path    string
		rawPath string
	}{
		{"/v1/transfer/../admin", ""},
		{"/v1/transfer/./secret", ""},
		{"//v1/transfer", ""},
		{"/v1/transfer\\admin", ""},
		{"/v1/transfer/ok", "/v1/transfer%2f..%2fadmin"},
		{"/v1/transfer/ok", "/v1/transfer/%2e%2e/admin"},
	}
	for _, tc := range traversalCases {
		res := eng.EvaluateRequest(EvalInput{
			Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
			Path: tc.path, RawPath: tc.rawPath, Body: []byte(`{"to":"vendor_ok","amount":10}`),
		})
		if res.Decision != DecisionDeny || res.ReasonCode != "PATH_INVALID" {
			t.Fatalf("path (%q, %q): expected PATH_INVALID, got %+v", tc.path, tc.rawPath, res)
		}
	}

	// Cleartext HTTP downgrade on protected service must be denied.
	resHTTP := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 80, UseTLS: false,
		Path: "/v1/transfer", Body: []byte(`{"to":"vendor_ok","amount":10}`),
	})
	if resHTTP.Decision != DecisionDeny || resHTTP.ReasonCode != "INSECURE_SCHEME_DENIED" {
		t.Fatalf("expected INSECURE_SCHEME_DENIED on cleartext HTTP, got %+v", resHTTP)
	}

	// Omitted port locks HTTPS to 443 -> non-443 port must not match.
	resPort := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 8443, UseTLS: true,
		Path: "/v1/transfer", Body: []byte(`{"to":"vendor_ok","amount":10}`),
	})
	if resPort.Decision != DecisionDeny || resPort.ReasonCode != "EGRESS_DENIED" {
		t.Fatalf("expected EGRESS_DENIED on non-443 port when port omitted, got %+v", resPort)
	}
}

func TestDailyLimitZeroAndCheckedOverflow(t *testing.T) {
	st, err := OpenState("")
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}

	// Explicit daily_limit=0 freezes all spend (fail-closed, NEVER unlimited!).
	if _, _, ok, err := st.ReserveDailySpend("bank", "req_1", 1, 0); err != nil || ok {
		t.Fatalf("expected daily_limit=0 to deny $0.01 spend, got ok=%v err=%v", ok, err)
	}

	// Checked int64 overflow protection.
	if _, _, ok, err := st.ReserveDailySpend("bank", "req_2", math.MaxInt64-5, math.MaxInt64); err != nil || !ok {
		t.Fatalf("expected large initial reserve to succeed: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := st.ReserveDailySpend("bank", "req_3", 10, math.MaxInt64); !errors.Is(err, ErrAmountOverflow) || ok {
		t.Fatalf("expected ErrAmountOverflow on int64 wraparound, got ok=%v err=%v", ok, err)
	}
}

func TestStatePersistenceFailureDoesNotDivergeMemoryAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}

	// Record 1 velocity hit and 1 spend entry, then verify restart restores BOTH.
	ok, err := st.CheckAndRecordVelocity("bank", 2)
	if err != nil || !ok {
		t.Fatalf("velocity 1: ok=%v err=%v", ok, err)
	}
	resID, _, ok, err := st.ReserveDailySpend("bank", "req_a", 1000, 5000)
	if err != nil || !ok {
		t.Fatalf("reserve 1: ok=%v err=%v", ok, err)
	}
	if err := st.MarkDispatched("bank", resID); err != nil {
		t.Fatalf("MarkDispatched: %v", err)
	}
	// Dispatched entry MUST NOT be releasable!
	if err := st.ReleaseSpend("bank", resID); !errors.Is(err, ErrSpendCannotRelease) {
		t.Fatalf("expected ErrSpendCannotRelease for DISPATCHING entry, got %v", err)
	}

	// Close first writer (releasing exclusive lock) and reopen from disk -> both velocity count (1/2) and spend (1000) must be restored!
	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}
	st2, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("reopen OpenState: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if got := st2.DailySpendSnapshot("bank"); got != 1000 {
		t.Fatalf("expected restored spend 1000, got %d", got)
	}
	if ok, err := st2.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
		t.Fatalf("expected 2nd velocity request to pass (2/2), got ok=%v err=%v", ok, err)
	}
	if ok, err := st2.CheckAndRecordVelocity("bank", 2); err != nil || ok {
		t.Fatalf("expected 3rd velocity request to be rate-limited after restart, got ok=%v err=%v", ok, err)
	}

	// Simulate cross-platform persistence failure (works on Unix AND Windows without
	// relying on POSIX chmod semantics) by placing a regular file where the parent
	// directory of state.json would be (fixes RC-P2-06).
	blockerFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blockerFile, []byte("block"), 0o600); err != nil {
		t.Fatalf("write blocker file: %v", err)
	}

	st2.path = filepath.Join(blockerFile, "state.json")
	before := st2.DailySpendSnapshot("bank")
	if _, _, ok, err := st2.ReserveDailySpend("bank", "req_fail", 500, 5000); err == nil || ok {
		t.Fatalf("expected persistence error on file-blocked dir, got ok=%v err=%v", ok, err)
	}
	if after := st2.DailySpendSnapshot("bank"); after != before {
		t.Fatalf("memory diverged from disk on persistence failure: before=%d after=%d", before, after)
	}
	if st2.BrokenErr() == nil {
		t.Fatal("RC-P0-01 REGRESSION: ReserveDailySpend persistence failure did not set BrokenErr()")
	}
}

func TestMultiMethodSameRouteAndStrictYAMLValidation(t *testing.T) {
	// Two services sharing host + path_prefix with disjoint methods (GET vs POST).
	validYAML := `
version: 1
services:
  - name: transfers-read
    host: api.bank.example.com
    path_prefix: /v1/transfers
    methods: ["GET"]
  - name: transfers-create
    host: api.bank.example.com
    path_prefix: /v1/transfers
    methods: ["POST"]
    extract:
      format: json
      amount: amount
      amount_scale: 100
      payee: to
    rules:
      auto_allow_max: 10000
`
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("Parse disjoint-method routes: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)
	resPost := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/transfers", Body: []byte(`{"to":"vendor_ok","amount":50}`),
	})
	if resPost.Decision != DecisionAllow || resPost.Service == nil || resPost.Service.Name != "transfers-create" {
		t.Fatalf("expected POST to match transfers-create, got %+v", resPost)
	}

	// Reject multi-document YAML.
	multiDoc := validYAML + "\n---\nversion: 1\nservices: []\n"
	if _, err := Parse([]byte(multiDoc)); err == nil {
		t.Fatal("expected Parse to reject multi-document YAML")
	}

	// Reject body_substitution without allowed_secrets.
	unscopedBodySub := `
version: 1
secrets:
  K1:
    from_env: ENV_K1
services:
  - name: bad-sub
    host: api.example.com
    methods: ["POST"]
    inject:
      body_substitution: true
`
	if _, err := Parse([]byte(unscopedBodySub)); err == nil {
		t.Fatal("expected Parse to reject body_substitution without allowed_secrets")
	}

	// Reject undeclared secret reference in headers.
	danglingRef := `
version: 1
secrets:
  K1:
    from_env: ENV_K1
services:
  - name: bad-ref
    host: api.example.com
    methods: ["POST"]
    inject:
      headers:
        Authorization: "Bearer {{VAULT:UNKNOWN_KEY}}"
`
	if _, err := Parse([]byte(danglingRef)); err == nil {
		t.Fatal("expected Parse to reject undeclared secret reference")
	}

	// Reject inverted thresholds (auto_allow_max > hard_deny_above).
	badThresholds := `
version: 1
services:
  - name: bad-thresh
    host: api.example.com
    methods: ["POST"]
    extract:
      format: json
      amount: amount
    rules:
      auto_allow_max: 50000
      hard_deny_above: 10000
`
	if _, err := Parse([]byte(badThresholds)); err == nil {
		t.Fatal("expected Parse to reject auto_allow_max > hard_deny_above")
	}
}

func TestStripeExampleDisplaysHumanAmountAndCurrency(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "examples", "policy.bank-and-stripe.yaml"))
	if err != nil {
		t.Fatalf("LoadFile example: %v", err)
	}
	st, _ := OpenState("")
	st.now = func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }
	eng := NewEngine(cfg, st)

	res := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.stripe.com", Port: 443, UseTLS: true,
		Path: "/v1/refunds", Body: []byte("charge=ch_001&amount=25000"),
	})
	if res.Decision != DecisionEscalate || res.Intent == nil {
		t.Fatalf("expected escalate for $250 stripe refund, got %+v", res)
	}
	if res.Intent.Currency != "USD" || !strings.Contains(res.Intent.AmountDisplay, "250.00") || !strings.Contains(res.Intent.AmountDisplay, "25000 minor") {
		t.Fatalf("unexpected Stripe display formatting: currency=%q display=%q", res.Intent.Currency, res.Intent.AmountDisplay)
	}

	// $800 exceeds the $500 daily_limit in the example policy and formats both limit & request cleanly.
	resOver := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.stripe.com", Port: 443, UseTLS: true,
		Path: "/v1/refunds", Body: []byte("charge=ch_001&amount=80000"),
	})
	if resOver.Decision != DecisionDeny || resOver.ReasonCode != "DAILY_LIMIT_EXCEEDED" || !strings.Contains(resOver.Message, "800.00") {
		t.Fatalf("expected DAILY_LIMIT_EXCEEDED with formatted display for $800, got %+v", resOver)
	}
}

func TestSpendTransitionsCrashRecoverySingleWriterLockAndFormOrder(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "ledger.json")

	// 1. Corrupt 0-byte state file MUST fail closed.
	if err := os.WriteFile(statePath, nil, 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if _, err := OpenState(statePath); err == nil {
		t.Fatal("expected OpenState to reject 0-byte state file")
	}
	_ = os.Remove(statePath)

	// 2. Single-writer exclusive lock blocks a second concurrent writer.
	st1, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState 1: %v", err)
	}
	if _, err := OpenState(statePath); !errors.Is(err, ErrStateLocked) {
		t.Fatalf("R-P1-02 REGRESSION: expected ErrStateLocked for second writer, got %v", err)
	}

	// 3. Explicit state transitions & rejection of unknown ID / illegal transitions.
	if err := st1.MarkDispatched("bank", "nonexistent"); !errors.Is(err, ErrSpendNotFound) {
		t.Fatalf("expected ErrSpendNotFound for missing ID, got %v", err)
	}
	id1, _, ok, err := st1.ReserveDailySpend("bank", "req_1", 1000, 10000)
	if err != nil || !ok {
		t.Fatalf("reserve 1: ok=%v err=%v", ok, err)
	}
	id2, _, ok, err := st1.ReserveDailySpend("bank", "req_2", 2000, 10000)
	if err != nil || !ok {
		t.Fatalf("reserve 2: ok=%v err=%v", ok, err)
	}
	id3, _, ok, err := st1.ReserveDailySpend("bank", "req_3", 3000, 10000)
	if err != nil || !ok {
		t.Fatalf("reserve 3: ok=%v err=%v", ok, err)
	}
	if err := st1.MarkDispatched("bank", id1); err != nil {
		t.Fatalf("MarkDispatched id1: %v", err)
	}
	if err := st1.MarkCommitted("bank", id1); err != nil {
		t.Fatalf("MarkCommitted id1: %v", err)
	}
	// Illegal backward transition COMMITTED -> DISPATCHING MUST fail.
	if err := st1.MarkDispatched("bank", id1); !errors.Is(err, ErrInvalidSpendTransition) {
		t.Fatalf("R-P1-01 REGRESSION: expected ErrInvalidSpendTransition for COMMITTED -> DISPATCHING, got %v", err)
	}
	// Leave id2 in DISPATCHING (simulating crash in-flight) and id3 in RESERVED (simulating crash pre-send).
	if err := st1.MarkDispatched("bank", id2); err != nil {
		t.Fatalf("MarkDispatched id2: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("st1.Close: %v", err)
	}

	// Reopen after simulated crash:
	// - id1 (1000) stays COMMITTED
	// - id2 (2000, was DISPATCHING) is promoted conservatively to UNKNOWN
	// - id3 (3000, was RESERVED) is discarded so orphaned pre-send capacity doesn't leak!
	st2, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState 2: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if got := st2.DailySpendSnapshot("bank"); got != 3000 {
		t.Fatalf("crash recovery spend mismatch: expected 3000 (1000 committed + 2000 unknown), got %d", got)
	}
	if status, exists := st2.SpendStatusOf("bank", id2); !exists || status != SpendUnknown {
		t.Fatalf("expected orphaned DISPATCHING entry to recover as UNKNOWN, got exists=%v status=%s", exists, status)
	}
	if _, exists := st2.SpendStatusOf("bank", id3); exists {
		t.Fatal("expected orphaned pre-dispatch RESERVED entry to be cleared on crash recovery")
	}

	// 4. Form multi-value parameter ordering preserved (R-P2-02).
	cfg := &ExtractConfig{Format: "form", Amount: "amount", AmountScale: 1}
	intent, err := ExtractAndHash("POST", "api.stripe.com", "/v1/jobs", "", []byte("steps=pack&steps=label&amount=100"), cfg)
	if err != nil {
		t.Fatalf("ExtractAndHash form: %v", err)
	}
	if string(intent.CanonicalBody) != "amount=100&steps=pack&steps=label" {
		t.Fatalf("R-P2-02 REGRESSION: form multi-value order altered: %s", string(intent.CanonicalBody))
	}

	// 5. Strict Parse rejects undeclared secret even when secrets map is empty, AND catches omitted vs explicit default port overlap (R-P2-03).
	if _, err := Parse([]byte(`
version: 1
services:
  - name: s1
    host: api.example.com
    methods: ["POST"]
    inject:
      headers:
        Authorization: "Bearer {{VAULT:UNDECLARED}}"
`)); err == nil {
		t.Fatal("R-P2-03 REGRESSION: expected Parse to reject undeclared secret when secrets section is omitted")
	}

	if _, err := Parse([]byte(`
version: 1
services:
  - name: s1
    host: api.example.com
    path_prefix: /v1/pay
    methods: ["POST"]
  - name: s2
    host: api.example.com
    port: 443
    path_prefix: /v1/pay
    methods: ["POST"]
`)); err == nil {
		t.Fatal("R-P2-03 REGRESSION: expected Parse to reject omitted default port 443 vs explicit port 443 route conflict")
	}
}

// TestBrokenLedgerHaltsAllSensitiveServicesIncludingWithoutDailyLimit verifies Codex F-P0-02:
// once a terminal ledger persistence failure marks StateStore broken, even a
// financial service WITHOUT daily_limit or max_requests_per_minute MUST be
// blocked fail-closed with STATE_PERSISTENCE_ERROR.
func TestBrokenLedgerHaltsAllSensitiveServicesIncludingWithoutDailyLimit(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &Config{
		Version: 1,
		Services: []ServiceRule{
			{
				Name:       "daily-capped",
				Host:       "api.bank.test",
				PathPrefix: "/v1/daily",
				Methods:    []string{"POST"},
				Extract:    &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      GuardrailRules{AutoAllowMax: i64(10000), DailyLimit: i64(50000)},
			},
			{
				Name:       "single-tx-only",
				Host:       "api.bank.test",
				PathPrefix: "/v1/single",
				Methods:    []string{"POST"},
				Extract:    &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      GuardrailRules{AutoAllowMax: i64(10000)}, // no daily_limit or velocity!
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "ledger")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	statePath := filepath.Join(stateDir, "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st.Close() }()

	resID, _, ok, err := st.ReserveDailySpend("daily-capped", "req_1", 1000, 50000)
	if err != nil || !ok {
		t.Fatalf("reserve: ok=%v err=%v", ok, err)
	}
	if err := st.MarkDispatched("daily-capped", resID); err != nil {
		t.Fatalf("MarkDispatched: %v", err)
	}

	// Force checkpoint compaction on next write and replace state.json with a
	// non-empty directory so os.Rename fails with a real OS error on Unix & Windows (RC-P2-06).
	st.SetCompactionThresholds(1, 0)
	_ = os.Remove(statePath)
	if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}

	if err := st.MarkCommitted("daily-capped", resID); err == nil {
		t.Fatal("expected MarkCommitted to fail when state.json target is a non-empty directory")
	}
	if st.BrokenErr() == nil {
		t.Fatal("F-P0-02 REGRESSION: real filesystem MarkCommitted failure did NOT set BrokenErr()")
	}

	// Restore target path -> store MUST STAY fail-closed broken until explicit recovery/restart!
	_ = os.RemoveAll(statePath)
	eng := NewEngine(cfg, st)
	resSingle := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.test", Port: 443, UseTLS: true,
		Path: "/v1/single", Body: []byte(`{"to":"vendor_ok","amount":10}`),
	})
	if resSingle.Decision != DecisionDeny || resSingle.ReasonCode != "STATE_PERSISTENCE_ERROR" || !resSingle.StateError {
		t.Fatalf("F-P0-02 REGRESSION: service without daily_limit was allowed while ledger was broken: %+v", resSingle)
	}
}

// TestAllSixLedgerPathsLockBrokenStateOnPersistenceFailure verifies Codex RC-P0-01:
// ANY real persistence failure across all 6 ledger mutation paths (velocity,
// reserve, dispatch, commit, unknown, release) MUST lock StateStore into
// ErrStateBroken so subsequent sensitive services WITHOUT daily_limit/velocity
// are strictly denied.
func TestAllSixLedgerPathsLockBrokenStateOnPersistenceFailure(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &Config{
		Version: 1,
		Services: []ServiceRule{
			{
				Name:       "single-limit-only",
				Host:       "api.bank.test",
				PathPrefix: "/v1/single",
				Methods:    []string{"POST"},
				Extract:    &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules:      GuardrailRules{AutoAllowMax: i64(10000)},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	breakStatePath := func(t *testing.T, statePath string) {
		t.Helper()
		_ = os.Remove(statePath)
		if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
			t.Fatalf("mkdir blocker: %v", err)
		}
	}

	cases := []struct {
		name string
		run  func(t *testing.T, st *StateStore, statePath string) error
	}{
		{
			name: "CheckAndRecordVelocity",
			run: func(t *testing.T, st *StateStore, statePath string) error {
				breakStatePath(t, statePath)
				_, err := st.CheckAndRecordVelocity("svc", 5)
				return err
			},
		},
		{
			name: "ReserveDailySpend",
			run: func(t *testing.T, st *StateStore, statePath string) error {
				breakStatePath(t, statePath)
				_, _, _, err := st.ReserveDailySpend("svc", "req_1", 1000, 50000)
				return err
			},
		},
		{
			name: "MarkDispatched",
			run: func(t *testing.T, st *StateStore, statePath string) error {
				resID, _, ok, err := st.ReserveDailySpend("svc", "req_1", 1000, 50000)
				if err != nil || !ok {
					t.Fatalf("setup reserve: ok=%v err=%v", ok, err)
				}
				breakStatePath(t, statePath)
				return st.MarkDispatched("svc", resID)
			},
		},
		{
			name: "MarkCommitted",
			run: func(t *testing.T, st *StateStore, statePath string) error {
				resID, _, ok, err := st.ReserveDailySpend("svc", "req_1", 1000, 50000)
				if err != nil || !ok {
					t.Fatalf("setup reserve: ok=%v err=%v", ok, err)
				}
				if err := st.MarkDispatched("svc", resID); err != nil {
					t.Fatalf("setup dispatch: %v", err)
				}
				breakStatePath(t, statePath)
				return st.MarkCommitted("svc", resID)
			},
		},
		{
			name: "MarkUnknown",
			run: func(t *testing.T, st *StateStore, statePath string) error {
				resID, _, ok, err := st.ReserveDailySpend("svc", "req_1", 1000, 50000)
				if err != nil || !ok {
					t.Fatalf("setup reserve: ok=%v err=%v", ok, err)
				}
				if err := st.MarkDispatched("svc", resID); err != nil {
					t.Fatalf("setup dispatch: %v", err)
				}
				breakStatePath(t, statePath)
				return st.MarkUnknown("svc", resID)
			},
		},
		{
			name: "ReleaseSpend",
			run: func(t *testing.T, st *StateStore, statePath string) error {
				resID, _, ok, err := st.ReserveDailySpend("svc", "req_1", 1000, 50000)
				if err != nil || !ok {
					t.Fatalf("setup reserve: ok=%v err=%v", ok, err)
				}
				breakStatePath(t, statePath)
				return st.ReleaseSpend("svc", resID)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			st, err := OpenState(statePath)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			defer func() { _ = st.Close() }()
			// Compact on each op so breaking state.json triggers a real OS rename error
			// on both Unix and Windows across all 6 ledger paths (pure WAL append
			// failures are tested separately in wal_test.go).
			st.SetCompactionThresholds(1, 0)

			if err := tc.run(t, st, statePath); err == nil {
				t.Fatalf("expected persistence error on %s", tc.name)
			}
			if st.BrokenErr() == nil {
				t.Fatalf("RC-P0-01 REGRESSION (%s): BrokenErr() remained nil after persistence failure", tc.name)
			}
			if !errors.Is(st.CheckWritable(), ErrStateBroken) {
				t.Fatalf("RC-P0-01 REGRESSION (%s): CheckWritable() = %v, want ErrStateBroken", tc.name, st.CheckWritable())
			}

			// Even after removing blocker directory, ledger MUST remain fail-closed!
			_ = os.RemoveAll(statePath)
			eng := NewEngine(cfg, st)
			res := eng.EvaluateRequest(EvalInput{
				Method: "POST", Host: "api.bank.test", Port: 443, UseTLS: true,
				Path: "/v1/single", Body: []byte(`{"to":"vendor_ok","amount":10}`),
			})
			if res.Decision != DecisionDeny || res.ReasonCode != "STATE_PERSISTENCE_ERROR" || !res.StateError {
				t.Fatalf("RC-P0-01 REGRESSION (%s): no-daily-limit service allowed after ledger failure: %+v", tc.name, res)
			}
		})
	}
}

func TestComputeIntentHashCanonicalizeBodyAndWildcardHost(t *testing.T) {
	h1, err := ComputeIntentHash("post", "API.Bank.Test", "/v1/transfer", "b=2&a=1", "json", []byte(`{"b": 2, "a": 1}`))
	if err != nil {
		t.Fatalf("ComputeIntentHash json 1: %v", err)
	}
	h2, err := ComputeIntentHash("POST", "api.bank.test", "/v1/transfer", "a=1&b=2", "json", []byte(`{"a":1,"b":2}`))
	if err != nil {
		t.Fatalf("ComputeIntentHash json 2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("expected canonical JSON intent hashes to match: %s vs %s", h1, h2)
	}
	if _, err := ComputeIntentHash("POST", "api.bank.test", "/v1/transfer", "", "json", []byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("expected duplicate JSON key to fail ComputeIntentHash")
	}

	formCanon, err := CanonicalizeBody("form", []byte("z=9&a=1&a=2"))
	if err != nil || string(formCanon) != "a=1&a=2&z=9" {
		t.Fatalf("CanonicalizeBody form = %q err=%v", string(formCanon), err)
	}
	rawCanon, err := CanonicalizeBody("raw", []byte("opaque"))
	if err != nil || string(rawCanon) != "opaque" {
		t.Fatalf("CanonicalizeBody raw = %q err=%v", string(rawCanon), err)
	}
	emptyCanon, err := CanonicalizeBody("json", []byte("   "))
	if err != nil || emptyCanon != nil {
		t.Fatalf("CanonicalizeBody empty = %v err=%v", emptyCanon, err)
	}

	// Wildcard host matching vs exact host precedence.
	if exact, ok := matchHost("sub.bank.example.com", "*.bank.example.com"); exact || !ok {
		t.Fatalf("expected wildcard match for sub.bank.example.com, got exact=%v ok=%v", exact, ok)
	}
	if _, ok := matchHost("bank.example.com", "*.bank.example.com"); ok {
		t.Fatal("wildcard *.bank.example.com must not match bare apex bank.example.com")
	}
}
