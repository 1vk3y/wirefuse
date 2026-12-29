package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestShadowEnforcementSchemaValidation(t *testing.T) {
	// Default enforcement must be "enforce" (fail-closed).
	cfg, err := Parse([]byte(`version: 1
services:
  - name: bank
    host: "api.bank.example.com"
    methods: ["POST"]
`))
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if cfg.Defaults.Enforcement != "enforce" || cfg.Services[0].Enforcement != "enforce" || cfg.Services[0].IsShadow() {
		t.Fatalf("expected default enforcement=enforce, got default=%q svc=%q", cfg.Defaults.Enforcement, cfg.Services[0].Enforcement)
	}

	// Inherit defaults.enforcement=shadow and allow per-service override back to enforce.
	cfg2, err := Parse([]byte(`version: 1
defaults:
  enforcement: shadow
services:
  - name: svc-shadow
    host: "a.example.com"
    methods: ["POST"]
  - name: svc-enforce
    host: "b.example.com"
    enforcement: enforce
    methods: ["POST"]
`))
	if err != nil {
		t.Fatalf("Parse shadow inheritance: %v", err)
	}
	if !cfg2.Services[0].IsShadow() || cfg2.Services[1].IsShadow() {
		t.Fatalf("expected svc-shadow=shadow and svc-enforce=enforce, got %q / %q", cfg2.Services[0].Enforcement, cfg2.Services[1].Enforcement)
	}

	// Invalid values rejected.
	for _, bad := range []string{
		"version: 1\ndefaults:\n  enforcement: dryrun\nservices: []\n",
		"version: 1\nservices:\n  - name: s\n    host: a.example.com\n    enforcement: permissive\n    methods: [GET]\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("expected invalid enforcement YAML to fail:\n%s", bad)
		}
	}
}

func TestShadowModeSimulatesAllRulesWithoutPollutingLedgerOrBreakingFailClosed(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	port443 := 443
	cfg := &Config{
		Version: 1,
		Defaults: DefaultsConfig{
			UnmatchedHost: "deny",
			Enforcement:   "enforce",
		},
		Services: []ServiceRule{
			{
				Name:        "shadow-bank",
				Host:        "api.bank.example.com",
				Port:        &port443,
				Enforcement: "shadow",
				PathPrefix:  "/v1/transfer",
				Methods:     []string{"POST"},
				Extract: &ExtractConfig{
					Format:      "json",
					Amount:      "amount",
					AmountScale: 100,
					Payee:       "to",
					Currency:    "currency",
				},
				Rules: GuardrailRules{
					PayeeDenylist:        []string{"attacker_*"},
					PayeeAllowlist:       []string{"vendor_*"},
					UnlistedPayeeAction:  "escalate",
					AutoAllowMax:         i64(10000),  // $100
					EscalateAbove:        i64(10000),  // > $100 -> HITL
					HardDenyAbove:        i64(100000), // > $1,000 -> hard deny
					DailyLimit:           i64(15000),  // $150 rolling 24h cap
					MaxRequestsPerMinute: 20,
				},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}

	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st.Close() }()

	eng := NewEngine(cfg, st)

	// 1. Security invariants NEVER relaxed by shadow mode:
	// 1a. Unmatched host -> still hard DENY EGRESS_DENIED
	resUnmatched := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "evil.example.com", Port: 443, UseTLS: true, Path: "/steal",
	})
	if resUnmatched.Decision != DecisionDeny || resUnmatched.ReasonCode != "EGRESS_DENIED" || resUnmatched.Shadow {
		t.Fatalf("unmatched host must fail closed even with shadow services: %+v", resUnmatched)
	}

	// 1b. Path traversal -> still hard DENY PATH_INVALID
	resPath := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/../v1/transfer",
	})
	if resPath.Decision != DecisionDeny || resPath.ReasonCode != "PATH_INVALID" || resPath.Shadow {
		t.Fatalf("path traversal must fail closed: %+v", resPath)
	}

	// 1c. Cleartext HTTP downgrade on sensitive shadow service -> still hard DENY INSECURE_SCHEME_DENIED
	resHTTP := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: false, Path: "/v1/transfer",
	})
	if resHTTP.Decision != DecisionDeny || resHTTP.ReasonCode != "INSECURE_SCHEME_DENIED" || resHTTP.Shadow {
		t.Fatalf("insecure HTTP downgrade must fail closed: %+v", resHTTP)
	}

	// 2. Business policy rules evaluated accurately in shadow mode (all return DecisionAllow + Shadow=true):
	cases := []struct {
		name          string
		method        string
		body          string
		wantWouldDec  Decision
		wantWouldCode string
	}{
		{"MethodDenied", "DELETE", `{}`, DecisionDeny, "METHOD_DENIED"},
		{"PayloadInvalid", "POST", `not-json`, DecisionDeny, "PAYLOAD_INVALID"},
		{"AmountMissing", "POST", `{"to":"vendor_ok"}`, DecisionDeny, "AMOUNT_MISSING"},
		{"PayeeDenied", "POST", `{"to":"attacker_1","amount":50}`, DecisionDeny, "PAYEE_DENIED"},
		{"HardAmountExceeded", "POST", `{"to":"vendor_ok","amount":5000}`, DecisionDeny, "HARD_AMOUNT_LIMIT_EXCEEDED"},
		{"AutoAllow1", "POST", `{"to":"vendor_ok","amount":80}`, DecisionAllow, "POLICY_AUTO_ALLOW"},
		{"EscalatePayee", "POST", `{"to":"new_partner","amount":50}`, DecisionEscalate, "PAYEE_REQUIRES_APPROVAL"},
		// Shadow rolling 24h sum is now $80 + $50 = $130; next $50 -> $180 > $150 daily limit!
		{"DailyLimitSimulated", "POST", `{"to":"vendor_ok","amount":50}`, DecisionDeny, "DAILY_LIMIT_EXCEEDED"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.EvaluateRequest(EvalInput{
				RequestID: "req_" + tc.name,
				Method:    tc.method,
				Host:      "api.bank.example.com",
				Port:      443,
				UseTLS:    true,
				Path:      "/v1/transfer",
				Body:      []byte(tc.body),
			})
			if res.Decision != DecisionAllow || !res.Shadow || res.ReasonCode != "POLICY_SHADOW_ALLOW" {
				t.Fatalf("%s: expected Shadow ALLOW, got decision=%s shadow=%v reason=%s", tc.name, res.Decision, res.Shadow, res.ReasonCode)
			}
			if res.ShadowWouldDecision != tc.wantWouldDec || res.ShadowWouldReason != tc.wantWouldCode {
				t.Fatalf("%s: got would=(%s, %s), want (%s, %s)", tc.name, res.ShadowWouldDecision, res.ShadowWouldReason, tc.wantWouldDec, tc.wantWouldCode)
			}
			if res.SpendReserveID != "" {
				t.Fatalf("%s: shadow mode must never reserve enforced spend ID, got %q", tc.name, res.SpendReserveID)
			}
		})
	}

	// Enforced StateStore must remain completely clean (0 spend recorded).
	if got := st.DailySpendSnapshot("shadow-bank"); got != 0 {
		t.Fatalf("shadow mode polluted enforced StateStore: DailySpendSnapshot=%d, want 0", got)
	}

	// 3. Broken ledger MUST still fail closed even for shadow services.
	_ = os.Remove(statePath)
	if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	_, _, _, _ = st.ReserveDailySpend("other", "req_trip", 100, 1000)
	if st.BrokenErr() == nil {
		t.Fatal("expected state store to enter broken state")
	}
	resBroken := eng.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/transfer", Body: []byte(`{"to":"vendor_ok","amount":10}`),
	})
	if resBroken.Decision != DecisionDeny || resBroken.ReasonCode != "STATE_PERSISTENCE_ERROR" || !resBroken.StateError {
		t.Fatalf("broken ledger must fail closed even on shadow service: %+v", resBroken)
	}
}
