package policy

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
					Format:          "json",
					Amount:          "amount",
					AmountScale:     100,
					Payee:           "to",
					Currency:        "currency",
					CurrencyDefault: "USD",
				},
				Rules: GuardrailRules{
					AllowedCurrencies:    []string{"USD"},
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
	// Block state.json.wal with a directory so first WAL open fails with a real OS error.
	walPath := statePath + ".wal"
	_ = os.Remove(walPath)
	if err := os.MkdirAll(filepath.Join(walPath, "blocker"), 0o700); err != nil {
		t.Fatalf("mkdir wal blocker: %v", err)
	}
	defer func() { _ = os.RemoveAll(walPath) }()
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

func TestV020P001MixedShadowEnforceRoutingOrderIndependent(t *testing.T) {
	yamlShadowFirst := `version: 1
services:
  - name: api-get-shadow
    host: "api.bank.example.com"
    port: 443
    enforcement: shadow
    path_prefix: "/v1/transfer"
    methods: ["GET"]
  - name: api-post-enforce
    host: "api.bank.example.com"
    port: 443
    enforcement: enforce
    path_prefix: "/v1/transfer"
    methods: ["POST"]
`
	yamlEnforceFirst := `version: 1
services:
  - name: api-post-enforce
    host: "api.bank.example.com"
    port: 443
    enforcement: enforce
    path_prefix: "/v1/transfer"
    methods: ["POST"]
  - name: api-get-shadow
    host: "api.bank.example.com"
    port: 443
    enforcement: shadow
    path_prefix: "/v1/transfer"
    methods: ["GET"]
`
	for name, raw := range map[string]string{
		"ShadowFirst":  yamlShadowFirst,
		"EnforceFirst": yamlEnforceFirst,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse([]byte(raw))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			st, _ := OpenState("")
			eng := NewEngine(cfg, st)

			// GET -> matched shadow rule
			rGet := eng.EvaluateRequest(EvalInput{Method: "GET", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer"})
			if rGet.Decision != DecisionAllow || !rGet.Shadow {
				t.Fatalf("GET: expected SHADOW ALLOW, got %+v", rGet)
			}
			// POST -> matched enforce rule
			rPost := eng.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer"})
			if rPost.Decision != DecisionAllow || rPost.Shadow {
				t.Fatalf("POST: expected ENFORCE ALLOW, got %+v", rPost)
			}
			// PATCH (undeclared) -> MUST be strictly ENFORCE DENY regardless of YAML order!
			rPatch := eng.EvaluateRequest(EvalInput{Method: "PATCH", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer"})
			if rPatch.Decision != DecisionDeny || rPatch.ReasonCode != "METHOD_DENIED" || rPatch.Shadow {
				t.Fatalf("V020-P0-01 REGRESSION (%s): undeclared PATCH must hard-deny, got %+v", name, rPatch)
			}
		})
	}

	// Single pure-shadow rule still simulates METHOD_DENIED in shadow mode.
	pureShadowCfg, err := Parse([]byte(`version: 1
services:
  - name: pure-shadow
    host: "api.bank.example.com"
    port: 443
    enforcement: shadow
    path_prefix: "/v1/transfer"
    methods: ["POST"]
`))
	if err != nil {
		t.Fatalf("Parse pure shadow: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(pureShadowCfg, st)
	rDel := eng.EvaluateRequest(EvalInput{Method: "DELETE", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer"})
	if rDel.Decision != DecisionAllow || !rDel.Shadow || rDel.ShadowWouldDecision != DecisionDeny || rDel.ShadowWouldReason != "METHOD_DENIED" {
		t.Fatalf("pure shadow route should simulate METHOD_DENIED, got %+v", rDel)
	}
}

func TestV020P101ShadowMatchesEnforceWindowAndBoundarySemantics(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	curTime := base
	nowFn := func() time.Time { return curTime }

	makeCfg := func(enforcement string, maxPerMin int, dailyLimit int64) *Config {
		port443 := 443
		lim := dailyLimit
		cfg := &Config{
			Version: 1,
			Services: []ServiceRule{
				{
					Name:        "svc",
					Host:        "api.bank.example.com",
					Port:        &port443,
					Enforcement: enforcement,
					PathPrefix:  "/v1/transfer",
					Methods:     []string{"POST"},
					Extract: &ExtractConfig{
						Format:      "json",
						Amount:      "amount",
						AmountScale: 1,
					},
					Rules: GuardrailRules{
						DailyLimit:           &lim,
						MaxRequestsPerMinute: maxPerMin,
					},
				},
			},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return cfg
	}

	// 1. Velocity: maxPerMin=1 at t=0, +30s, +60s (exact boundary!), +60s+1ns
	stEnfVel, _ := OpenState("")
	stEnfVel.now = nowFn
	engEnfVel := NewEngine(makeCfg("enforce", 1, 100000), stEnfVel)
	engEnfVel.now = nowFn

	stShVel, _ := OpenState("")
	engShVel := NewEngine(makeCfg("shadow", 1, 100000), stShVel)
	engShVel.now = nowFn

	velSteps := []struct {
		offset time.Duration
		want   Decision
	}{
		{0, DecisionAllow},
		{30 * time.Second, DecisionDeny},
		{60 * time.Second, DecisionDeny},                  // exact 60s inclusive boundary -> still in window
		{60*time.Second + time.Nanosecond, DecisionAllow}, // 60s+1ns -> expired, allowed!
		{61 * time.Second, DecisionDeny},                  // rejected 30s/60s calls did NOT pollute window
	}
	for i, step := range velSteps {
		curTime = base.Add(step.offset)
		re := engEnfVel.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1}`)})
		rs := engShVel.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1}`)})
		if re.Decision != step.want {
			t.Fatalf("vel step %d (offset=%v): enforce=%s want=%s", i, step.offset, re.Decision, step.want)
		}
		if rs.ShadowWouldDecision != re.Decision {
			t.Fatalf("V020-P1-01 REGRESSION vel step %d (offset=%v): shadow_would=%s != enforce=%s", i, step.offset, rs.ShadowWouldDecision, re.Decision)
		}
	}

	// 2. Daily spend: limit=100, sequence 80 (ALLOW), 30 (DENY), 10 (ALLOW), exact 24h (DENY), 24h+1ns (ALLOW)
	curTime = base
	stEnfSp, _ := OpenState("")
	stEnfSp.now = nowFn
	engEnfSp := NewEngine(makeCfg("enforce", 0, 100), stEnfSp)
	engEnfSp.now = nowFn

	stShSp, _ := OpenState("")
	engShSp := NewEngine(makeCfg("shadow", 0, 100), stShSp)
	engShSp.now = nowFn

	spendSteps := []struct {
		offset time.Duration
		body   string
		want   Decision
	}{
		{0, `{"amount":80}`, DecisionAllow},
		{time.Second, `{"amount":30}`, DecisionDeny},
		{2 * time.Second, `{"amount":10}`, DecisionAllow},                // 80 + 10 = 90 <= 100 (rejected 30 was NOT added!)
		{24 * time.Hour, `{"amount":20}`, DecisionDeny},                  // exact 24h inclusive boundary -> 80 still active -> 90+20 > 100
		{24*time.Hour + time.Nanosecond, `{"amount":85}`, DecisionAllow}, // 80 expired -> 10 + 85 = 95 <= 100
	}
	for i, step := range spendSteps {
		curTime = base.Add(step.offset)
		re := engEnfSp.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(step.body)})
		if re.Decision == DecisionAllow && re.SpendReserveID != "" {
			if err := stEnfSp.MarkDispatched(re.LedgerKey, re.SpendReserveID); err != nil {
				t.Fatalf("spend step %d MarkDispatched: %v", i, err)
			}
			if err := stEnfSp.MarkCommitted(re.LedgerKey, re.SpendReserveID); err != nil {
				t.Fatalf("spend step %d MarkCommitted: %v", i, err)
			}
		}
		rs := engShSp.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(step.body)})
		if re.Decision != step.want {
			t.Fatalf("spend step %d (%s @ %v): enforce=%s want=%s", i, step.body, step.offset, re.Decision, step.want)
		}
		if rs.ShadowWouldDecision != re.Decision {
			t.Fatalf("V020-P1-01 REGRESSION spend step %d (%s @ %v): shadow_would=%s != enforce=%s", i, step.body, step.offset, rs.ShadowWouldDecision, re.Decision)
		}
	}

	// 3. int64 MaxInt64 boundary: MaxInt64 allowed once, +1 denied without wrap.
	curTime = base
	stMax, _ := OpenState("")
	engMax := NewEngine(makeCfg("shadow", 0, math.MaxInt64), stMax)
	engMax.now = nowFn
	r1 := engMax.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":9223372036854775807}`)})
	r2 := engMax.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1}`)})
	if r1.ShadowWouldDecision != DecisionAllow || r2.ShadowWouldDecision != DecisionDeny {
		t.Fatalf("MaxInt64 boundary failed: r1=%+v r2=%+v", r1, r2)
	}
}

func TestV020P201ShadowTrackerBoundedMemoryAndCompaction(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curTime := base
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	port443 := 443
	lim := int64(10)
	cfg := &Config{
		Version: 1,
		Services: []ServiceRule{
			{
				Name:        "burst",
				Host:        "api.bank.example.com",
				Port:        &port443,
				Enforcement: "shadow",
				PathPrefix:  "/v1/transfer",
				Methods:     []string{"POST"},
				Extract:     &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 1},
				Rules:       GuardrailRules{DailyLimit: &lim, MaxRequestsPerMinute: 10},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)
	eng.now = nowFn

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 250; j++ {
				eng.EvaluateRequest(EvalInput{
					Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
					Path: "/v1/transfer", Body: []byte(`{"amount":1}`),
				})
			}
		}()
	}
	wg.Wait()

	reqLen, _, spendLen, _, spendSum := eng.ShadowWindowStats("burst")
	if reqLen != 10 || spendLen != 10 || spendSum != 10 {
		t.Fatalf("V020-P2-01 REGRESSION: expected bounded 10 entries (not 4000), got reqLen=%d spendLen=%d spendSum=%d", reqLen, spendLen, spendSum)
	}

	// Fill 300 valid entries then advance 25h and verify backing slice shrinks!
	limBig := int64(1000)
	cfg.Services[0].Rules.DailyLimit = &limBig
	cfg.Services[0].Rules.MaxRequestsPerMinute = 1000
	eng2 := NewEngine(cfg, st)
	eng2.now = nowFn
	for i := 0; i < 300; i++ {
		eng2.EvaluateRequest(EvalInput{
			Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
			Path: "/v1/transfer", Body: []byte(`{"amount":1}`),
		})
	}
	mu.Lock()
	curTime = base.Add(25 * time.Hour)
	mu.Unlock()
	eng2.EvaluateRequest(EvalInput{
		Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/transfer", Body: []byte(`{"amount":1}`),
	})
	rL, rC, sL, sC, sSum := eng2.ShadowWindowStats("burst")
	if rL != 1 || sL != 1 || sSum != 1 || rC > 64 || sC > 64 {
		t.Fatalf("V020-P2-01 REGRESSION: backing slice did not compact after expiration: req=(%d/%d) spend=(%d/%d) sum=%d", rL, rC, sL, sC, sSum)
	}
}

func TestV020P202ShadowCarryoverAcrossCompatibleReload(t *testing.T) {
	port443 := 443
	makeCfg := func(scale, limit int64) *Config {
		lim := limit
		cfg := &Config{
			Version: 1,
			Services: []ServiceRule{
				{
					Name:        "bank-sh",
					Host:        "api.bank.example.com",
					Port:        &port443,
					Enforcement: "shadow",
					PathPrefix:  "/v1/transfer",
					Methods:     []string{"POST"},
					Extract:     &ExtractConfig{Format: "json", Amount: "amount", AmountScale: scale},
					Rules:       GuardrailRules{DailyLimit: &lim},
				},
			},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return cfg
	}

	st, _ := OpenState("")
	eng1 := NewEngine(makeCfg(1, 100), st)
	r1 := eng1.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80}`)})
	if r1.ShadowWouldDecision != DecisionAllow {
		t.Fatalf("r1: %+v", r1)
	}

	// Compatible reload (identical accounting unit): shadow history MUST be preserved!
	eng2 := NewEngineWithCarryover(makeCfg(1, 100), st, eng1)
	r2 := eng2.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":30}`)})
	if r2.ShadowWouldDecision != DecisionDeny || r2.ShadowWouldReason != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("V020-P2-02 REGRESSION: compatible reload lost shadow spend window: %+v", r2)
	}
	r3 := eng2.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":10}`)})
	if r3.ShadowWouldDecision != DecisionAllow {
		t.Fatalf("80+10 should still be allowed after compatible reload: %+v", r3)
	}

	// Incompatible accounting unit change (scale 1 -> 100): shadow window resets cleanly.
	eng3 := NewEngineWithCarryover(makeCfg(100, 10000), st, eng2)
	r4 := eng3.EvaluateRequest(EvalInput{Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":30}`)})
	if r4.ShadowWouldDecision != DecisionAllow {
		t.Fatalf("incompatible unit change should start fresh shadow window: %+v", r4)
	}
}

func TestV020P002ReloadLedgerUnitCompatibility(t *testing.T) {
	port443 := 443
	makeCfg := func(enforcement string, scale, limit int64, curDef string) *Config {
		lim := limit
		cfg := &Config{
			Version: 1,
			Services: []ServiceRule{
				{
					Name:        "unit-bank",
					Host:        "api.bank.example.com",
					Port:        &port443,
					Enforcement: enforcement,
					PathPrefix:  "/v1/transfer",
					Methods:     []string{"POST"},
					Extract:     &ExtractConfig{Format: "json", Amount: "amount", AmountScale: scale, CurrencyDefault: curDef},
					Rules:       GuardrailRules{DailyLimit: &lim},
				},
			},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return cfg
	}

	st, _ := OpenState("")
	cfgScale1 := makeCfg("enforce", 1, 100, "USD")
	cfgScale100 := makeCfg("enforce", 100, 10000, "USD")
	cfgScale1Limit200 := makeCfg("enforce", 1, 200, "USD")
	cfgEUR := makeCfg("enforce", 1, 100, "EUR")
	cfgShadow := makeCfg("shadow", 1, 100, "USD")

	// Reserve 80 under scale=1 (tagged with unit).
	eng := NewEngine(cfgScale1, st)
	res := eng.EvaluateRequest(EvalInput{RequestID: "r1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80}`)})
	if res.Decision != DecisionAllow {
		t.Fatalf("reserve 80 failed: %+v", res)
	}

	// 1. In-place scale change 1 -> 100 rejected!
	if err := CheckReloadLedgerCompatibility(cfgScale1, cfgScale100, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02 REGRESSION: expected ErrIncompatibleLedgerUnit for scale 1->100, got %v", err)
	}
	// 2. Currency default change USD -> EUR rejected!
	if err := CheckReloadLedgerCompatibility(cfgScale1, cfgEUR, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("expected ErrIncompatibleLedgerUnit for USD->EUR, got %v", err)
	}
	// 3. Same unit with updated daily_limit (100 -> 200) allowed!
	if err := CheckReloadLedgerCompatibility(cfgScale1, cfgScale1Limit200, st); err != nil {
		t.Fatalf("compatible limit change should succeed, got %v", err)
	}
	// 4. Shadow bounce (enforce scale=1 -> shadow -> enforce scale=100) still rejected because active state entry carries scale=1 unit!
	if err := CheckReloadLedgerCompatibility(cfgShadow, cfgScale100, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02 REGRESSION: shadow bounce bypassed persisted unit check: %v", err)
	}
	// 5. Remove-then-readd with scale=100 still rejected because state has active entry!
	emptyCfg := &Config{Version: 1}
	_ = emptyCfg.NormalizeAndValidate()
	if err := CheckReloadLedgerCompatibility(emptyCfg, cfgScale100, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02 REGRESSION: remove-then-readd bypassed persisted unit check: %v", err)
	}
}

func TestV020P002WriteBoundaryUnitGuardAndMigration(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second)
	cur := base
	nowFn := func() time.Time { return cur }

	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	st.now = nowFn

	const unit1 = "fmt=json|amt=amount|scale=1|cur=|curdef=USD"
	const unit100 = "fmt=json|amt=amount|scale=100|cur=|curdef=USD"

	// 1. Direct write-boundary check: active unit1 entry rejects unit100 reservation.
	if _, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r1", unit1, 80, 100); err != nil || !ok {
		t.Fatalf("first unit1 reserve: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r2", unit100, 3000, 10000); !errors.Is(err, ErrIncompatibleLedgerUnit) || ok {
		t.Fatalf("V020-P0-02-A REGRESSION: write boundary allowed unit100 over active unit1: ok=%v err=%v", ok, err)
	}

	// 2. Active unit pinning rejects both stale conflicting units AND empty-unit
	// writes (Codex Section 6 P2) even when the ledger has no active entries yet.
	stEmpty, _ := OpenState("")
	stEmpty.now = nowFn
	if err := stEmpty.BindEnforcedUnits(map[string]string{"bank": unit100}); err != nil {
		t.Fatalf("BindEnforcedUnits: %v", err)
	}
	if _, _, ok, err := stEmpty.ReserveDailySpendWithUnit("bank", "stale", unit1, 80, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) || ok {
		t.Fatalf("V020-P0-02-A REGRESSION: stale unit1 bypassed active unit100 pin: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := stEmpty.ReserveDailySpend("bank", "untagged-bound", 80, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) || ok {
		t.Fatalf("Section-6-P2 REGRESSION: empty-unit ReserveDailySpend bypassed active unit100 pin: ok=%v err=%v", ok, err)
	}
	// Empty-unit ReserveDailySpend is ALSO rejected on an unbound store when active tagged entries already exist.
	if _, _, ok, err := st.ReserveDailySpend("bank", "untagged-tagged", 10, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) || ok {
		t.Fatalf("Section-6-P2 REGRESSION: empty-unit ReserveDailySpend wrote onto active unit1 entries: ok=%v err=%v", ok, err)
	}
	_ = st.Close()

	// 3. Legacy v0.1.0 untagged active entry: rejected globally by ValidateNoActiveLegacyUnits
	// and BindEnforcedUnits, migrated atomically with 2-phase PendingMigration marker,
	// and permanently tagged on disk.
	legPath := filepath.Join(t.TempDir(), "legacy-state.json")
	legSt, err := OpenState(legPath)
	if err != nil {
		t.Fatalf("OpenState legacy: %v", err)
	}
	legSt.now = nowFn
	resID, _, ok, err := legSt.ReserveDailySpend("unit", "leg1", 80, 100)
	if err != nil || !ok {
		t.Fatalf("legacy ReserveDailySpend: ok=%v err=%v", ok, err)
	}
	if err := legSt.MarkDispatched("unit", resID); err != nil {
		t.Fatalf("MarkDispatched: %v", err)
	}
	if err := legSt.MarkCommitted("unit", resID); err != nil {
		t.Fatalf("MarkCommitted: %v", err)
	}

	// Global startup check MUST reject active untagged legacy entries even when no services are passed.
	if err := legSt.ValidateNoActiveLegacyUnits(); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02-B1 REGRESSION: ValidateNoActiveLegacyUnits missed untagged legacy entry: %v", err)
	}
	// Default BindEnforcedUnits MUST reject active untagged legacy entries (even for unit1!).
	if err := legSt.BindEnforcedUnits(map[string]string{"unit": unit100}); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02-B REGRESSION: untagged legacy ledger accepted unit100: %v", err)
	}
	if err := legSt.BindEnforcedUnits(map[string]string{"unit": unit1}); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02-B REGRESSION: untagged legacy ledger accepted unit1 without migration: %v", err)
	}
	// Write boundary also rejects reserving with a tagged unit over an unmigrated legacy entry.
	if _, _, _, err := legSt.ReserveDailySpendWithUnit("unit", "r2", unit100, 3000, 10000); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("write boundary must reject tagged reserve over unmigrated legacy entry: %v", err)
	}

	// Explicit migration stamps unit1 + PendingMigration atomically onto disk.
	pm, err := legSt.MigrateLegacyUnits(map[string]string{"unit": unit1})
	if err != nil || pm == nil || pm.Migrated != 1 || !strings.HasPrefix(pm.ID, "mig_") {
		t.Fatalf("MigrateLegacyUnits: pm=%+v err=%v", pm, err)
	}
	// Before PendingMigration is cleared (audit reconciliation incomplete), BindEnforcedUnits,
	// ValidateNoActiveLegacyUnits, ReserveDailySpendWithUnit, and a second MigrateLegacyUnits MUST fail closed!
	if err := legSt.ValidateNoActiveLegacyUnits(); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("ValidateNoActiveLegacyUnits should fail while PendingMigration is uncleared: %v", err)
	}
	if err := legSt.BindEnforcedUnits(map[string]string{"unit": unit1}); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("BindEnforcedUnits should fail while PendingMigration is uncleared: %v", err)
	}
	if _, _, _, err := legSt.ReserveDailySpendWithUnit("unit", "r-pending", unit1, 10, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("ReserveDailySpendWithUnit should fail while PendingMigration is uncleared: %v", err)
	}
	if err := legSt.ClearPendingMigration("mig_wrong_id"); err == nil {
		t.Fatal("ClearPendingMigration with mismatched ID must fail")
	}
	if err := legSt.ClearPendingMigration(pm.ID); err != nil {
		t.Fatalf("ClearPendingMigration: %v", err)
	}
	if legSt.PendingMigration() != nil {
		t.Fatalf("expected nil PendingMigration after clear, got %+v", legSt.PendingMigration())
	}
	if err := legSt.ValidateNoActiveLegacyUnits(); err != nil {
		t.Fatalf("ValidateNoActiveLegacyUnits after migration: %v", err)
	}
	if err := legSt.BindEnforcedUnits(map[string]string{"unit": unit1}); err != nil {
		t.Fatalf("BindEnforcedUnits after migration: %v", err)
	}
	_ = legSt.Close()

	// Reopen from disk: tagged entries now permanently reject unit100 (even if MigrateLegacyUnits is retried!).
	reopened, err := OpenState(legPath)
	if err != nil {
		t.Fatalf("reopen legacy: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	reopened.now = nowFn
	if reopened.PendingMigration() != nil {
		t.Fatalf("reopened state should have nil PendingMigration, got %+v", reopened.PendingMigration())
	}
	if err := reopened.ValidateNoActiveLegacyUnits(); err != nil {
		t.Fatalf("reopened ValidateNoActiveLegacyUnits: %v", err)
	}
	if err := reopened.BindEnforcedUnits(map[string]string{"unit": unit100}); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("reopened migrated ledger accepted unit100: %v", err)
	}
	if _, err := reopened.MigrateLegacyUnits(map[string]string{"unit": unit100}); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("MigrateLegacyUnits must never overwrite already-tagged unit1 with unit100: %v", err)
	}
	if err := reopened.BindEnforcedUnits(map[string]string{"unit": unit1}); err != nil {
		t.Fatalf("reopened migrated ledger should accept matching unit1: %v", err)
	}

	// 4. Naturally expired (>24h) committed legacy untagged entries do NOT block ValidateNoActiveLegacyUnits or BindEnforcedUnits.
	expSt, _ := OpenState("")
	expSt.now = nowFn
	oldID, _, _, _ := expSt.ReserveDailySpend("unit", "old", 80, 100)
	_ = expSt.MarkDispatched("unit", oldID)
	_ = expSt.MarkCommitted("unit", oldID)
	cur = base.Add(25 * time.Hour)
	if err := expSt.ValidateNoActiveLegacyUnits(); err != nil {
		t.Fatalf("expired legacy entries should not block ValidateNoActiveLegacyUnits: %v", err)
	}
	if err := expSt.BindEnforcedUnits(map[string]string{"unit": unit100}); err != nil {
		t.Fatalf("expired legacy entries should not block startup: %v", err)
	}
}

func TestV020P201ShadowWindowO1FastPathAndNonMonotonicFallback(t *testing.T) {
	base := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cur := base
	nowFn := func() time.Time { return cur }
	w := newShadowServiceWindow("unit")

	// Fill 4096 monotonic entries inside the window.
	for i := 0; i < 4096; i++ {
		cur = base.Add(time.Duration(i) * time.Millisecond)
		if !w.checkAndRecordVelocity(5000, nowFn) {
			t.Fatalf("velocity rejected at %d", i)
		}
		if _, ok, _ := w.checkAndRecordSpend(1, 5000, nowFn); !ok {
			t.Fatalf("spend rejected at %d", i)
		}
	}
	// Advance to expire first 2000 entries -> verify head pops & sum stays exact!
	cur = base.Add(24*time.Hour + 2000*time.Millisecond)
	sumAfter, ok, _ := w.checkAndRecordSpend(5, 5000, nowFn)
	if !ok {
		t.Fatal("expected spend after partial expiry to succeed")
	}
	// Remaining entries: indices 2000..4095 (2096 entries * 1) + new 5 = 2101.
	if sumAfter != 2101 {
		t.Fatalf("running spendSum mismatch after monotonic head pop: got %d, want 2101", sumAfter)
	}

	// Non-monotonic clock rewind inserts in sorted order so subsequent calls stay O(1)!
	cur = base.Add(24*time.Hour + 1500*time.Millisecond)
	if !w.checkAndRecordVelocity(5000, nowFn) {
		t.Fatal("expected rewound velocity to succeed")
	}
	sumRewind, ok, _ := w.checkAndRecordSpend(2, 5000, nowFn)
	if !ok || sumRewind != 2103 {
		t.Fatalf("non-monotonic rewind failed: ok=%v sum=%d want=2103", ok, sumRewind)
	}
	// Verify internal slices remain strictly sorted after backward clock step!
	for i := w.reqHead + 1; i < len(w.reqs); i++ {
		if w.reqs[i] < w.reqs[i-1] {
			t.Fatalf("reqs unsorted after clock rewind at index %d: %d < %d", i, w.reqs[i], w.reqs[i-1])
		}
	}
	for i := w.spendHead + 1; i < len(w.spends); i++ {
		if w.spends[i].ts < w.spends[i-1].ts {
			t.Fatalf("spends unsorted after clock rewind at index %d: %d < %d", i, w.spends[i].ts, w.spends[i-1].ts)
		}
	}
	// Verify subsequent expiry pops the earlier-timestamped rewound entry in exact chronological order.
	cur = base.Add(48*time.Hour + 1500*time.Millisecond + time.Nanosecond)
	sumAfterRewindExpire, ok, _ := w.checkAndRecordSpend(10, 5000, nowFn)
	// Only the (24h+2000ms, amt=5) entry remains active -> 5 + 10 = 15!
	if !ok || sumAfterRewindExpire != 15 {
		t.Fatalf("expected sum=15 after rewound entry expired, got ok=%v sum=%d", ok, sumAfterRewindExpire)
	}

	// Concurrent 8-goroutine stress with real wall clock: slices stay strictly sorted and exact!
	wc := newShadowServiceWindow("concurrent")
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = wc.checkAndRecordVelocity(10000, time.Now)
				_, _, _ = wc.checkAndRecordSpend(1, 10000, time.Now)
			}
		}()
	}
	wg.Wait()
	rLen, _, sLen, _, sSum := wc.stats()
	if rLen != 1600 || sLen != 1600 || sSum != 1600 {
		t.Fatalf("concurrent shadow stats mismatch: req=%d spend=%d sum=%d", rLen, sLen, sSum)
	}
	for i := wc.reqHead + 1; i < len(wc.reqs); i++ {
		if wc.reqs[i] < wc.reqs[i-1] {
			t.Fatalf("concurrent reqs unsorted at %d", i)
		}
	}
	for i := wc.spendHead + 1; i < len(wc.spends); i++ {
		if wc.spends[i].ts < wc.spends[i-1].ts {
			t.Fatalf("concurrent spends unsorted at %d", i)
		}
	}
}

func TestV020UnifiedAmountOverflowReasonCode(t *testing.T) {
	port443 := 443
	makeEng := func(enforcement string) *Engine {
		lim := int64(math.MaxInt64)
		cfg := &Config{
			Version: 1,
			Services: []ServiceRule{
				{
					Name:        "ovf",
					Host:        "api.bank.example.com",
					Port:        &port443,
					Enforcement: enforcement,
					PathPrefix:  "/v1/transfer",
					Methods:     []string{"POST"},
					Extract:     &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 1},
					Rules:       GuardrailRules{DailyLimit: &lim},
				},
			},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		st, _ := OpenState("")
		return NewEngine(cfg, st)
	}

	engEnf := makeEng("enforce")
	engSh := makeEng("shadow")

	// Fill MaxInt64, then add 1 -> BOTH Enforce and Shadow report AMOUNT_OVERFLOW!
	_ = engEnf.EvaluateRequest(EvalInput{RequestID: "e1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":9223372036854775807}`)})
	_ = engSh.EvaluateRequest(EvalInput{RequestID: "s1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":9223372036854775807}`)})

	re := engEnf.EvaluateRequest(EvalInput{RequestID: "e2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1}`)})
	rs := engSh.EvaluateRequest(EvalInput{RequestID: "s2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1}`)})

	if re.Decision != DecisionDeny || re.ReasonCode != "AMOUNT_OVERFLOW" || re.StateError {
		t.Fatalf("enforce overflow expected DENY/AMOUNT_OVERFLOW (StateError=false), got %+v", re)
	}
	if rs.ShadowWouldDecision != DecisionDeny || rs.ShadowWouldReason != "AMOUNT_OVERFLOW" {
		t.Fatalf("shadow overflow expected would=DENY/AMOUNT_OVERFLOW, got %+v", rs)
	}
}
