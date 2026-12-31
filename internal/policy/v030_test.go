package policy

import (
	"errors"
	"math"
	"path/filepath"
	"testing"
	"time"
)

// TestV020R4P301ClearPendingMigrationRejectsEmptyID verifies Codex's Round 4
// non-blocking P3 hardening item: ClearPendingMigration("") MUST fail when a
// pending migration marker is active, while remaining idempotent when nil.
func TestV020R4P301ClearPendingMigrationRejectsEmptyID(t *testing.T) {
	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Idempotent no-op when no pending migration exists.
	if err := st.ClearPendingMigration(""); err != nil {
		t.Fatalf("ClearPendingMigration('') when nil should be no-op, got %v", err)
	}

	resID, _, ok, err := st.ReserveDailySpend("bank", "r1", 50, 100)
	if err != nil || !ok {
		t.Fatalf("reserve: ok=%v err=%v", ok, err)
	}
	_ = st.MarkDispatched("bank", resID)
	_ = st.MarkCommitted("bank", resID)

	const unit1 = "fmt=json|amt=amount|scale=1|cur=|curdef=USD"
	pm, err := st.MigrateLegacyUnits(map[string]string{"bank": unit1})
	if err != nil || pm == nil {
		t.Fatalf("MigrateLegacyUnits: pm=%+v err=%v", pm, err)
	}

	// Empty string MUST be rejected while pending migration is active!
	if err := st.ClearPendingMigration(""); err == nil {
		t.Fatal("V020-R4-P3-01 REGRESSION: ClearPendingMigration('') cleared active pending migration")
	}
	if st.PendingMigration() == nil || st.PendingMigration().ID != pm.ID {
		t.Fatalf("pending migration should still be intact, got %+v", st.PendingMigration())
	}
	if err := st.ClearPendingMigration(pm.ID); err != nil {
		t.Fatalf("ClearPendingMigration(exact ID): %v", err)
	}
}

func TestV030MultiAgentSchemaAndPolicyIsolation(t *testing.T) {
	// 1. Disjoint agents sharing the exact same (host, path, method) are ALLOWED
	// and get completely isolated tiers, caps, and IntentHashes.
	cfg, err := Parse([]byte(`version: 1
defaults:
  unmatched_host: passthrough
secrets:
  TOK_JUNIOR:
    from_env: TOK_JUNIOR
  TOK_SENIOR:
    from_env: TOK_SENIOR
agents:
  - id: "junior-bot"
    token_secret: "TOK_JUNIOR"
  - id: "senior-bot"
    token_secret: "TOK_SENIOR"
services:
  - name: "bank-junior"
    host: "api.bank.example.com"
    port: 443
    agents: ["junior-bot"]
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      currency_default: "USD"
    rules:
      auto_allow_max: 5000
      hard_deny_above: 20000
      daily_limit: 10000
      max_requests_per_minute: 2
  - name: "bank-senior"
    host: "api.bank.example.com"
    port: 443
    agents: ["senior-bot"]
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      currency_default: "USD"
    rules:
      auto_allow_max: 50000
      hard_deny_above: 100000
      daily_limit: 80000
  - name: "senior-only-vault"
    host: "vault.bank.example.com"
    port: 443
    agents: ["senior-bot"]
    path_prefix: "/v1/sweep"
    methods: ["POST"]
`))
	if err != nil {
		t.Fatalf("Parse valid multi-agent policy: %v", err)
	}

	st, _ := OpenState("")
	eng := NewEngine(cfg, st)

	// Junior $40 -> ALLOW; Junior $100 -> ESCALATE (exceeds 5000 cents).
	rJ1 := eng.EvaluateRequest(EvalInput{
		RequestID: "j1", AgentID: "junior-bot", Method: "POST",
		Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/transfer", Body: []byte(`{"amount":40}`),
	})
	if rJ1.Decision != DecisionAllow || rJ1.Service.Name != "bank-junior" || rJ1.LedgerKey != "bank-junior|agent=junior-bot" {
		t.Fatalf("unexpected junior $40 result: %+v", rJ1)
	}

	// Senior $400 -> ALLOW on bank-senior!
	rS1 := eng.EvaluateRequest(EvalInput{
		RequestID: "s1", AgentID: "senior-bot", Method: "POST",
		Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/transfer", Body: []byte(`{"amount":400}`),
	})
	if rS1.Decision != DecisionAllow || rS1.Service.Name != "bank-senior" || rS1.LedgerKey != "bank-senior|agent=senior-bot" {
		t.Fatalf("unexpected senior $400 result: %+v", rS1)
	}

	// Junior hitting senior-only-vault MUST hard-deny AGENT_DENIED even though unmatched_host=passthrough!
	rDenied := eng.EvaluateRequest(EvalInput{
		RequestID: "j2", AgentID: "junior-bot", Method: "POST",
		Host: "vault.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/sweep", Body: []byte(`{}`),
	})
	if rDenied.Decision != DecisionDeny || rDenied.ReasonCode != "AGENT_DENIED" {
		t.Fatalf("expected AGENT_DENIED for unauthorized agent, got %+v", rDenied)
	}

	// Identical payload from two different agents MUST produce DIFFERENT IntentHashes!
	inA := EvalInput{RequestID: "a", AgentID: "junior-bot", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80}`)}
	inB := EvalInput{RequestID: "b", AgentID: "senior-bot", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80}`)}
	resA := eng.EvaluateRequest(inA)
	resB := eng.EvaluateRequest(inB)
	if resA.Intent == nil || resB.Intent == nil || resA.Intent.IntentHash == resB.Intent.IntentHash {
		t.Fatalf("cross-agent IntentHash collision: A=%v B=%v", resA.Intent, resB.Intent)
	}

	// 2. Shared service with wildcard agents still isolates daily_limit per agent!
	sharedCfg, err := Parse([]byte(`version: 1
secrets:
  T1:
    from_env: T1
  T2:
    from_env: T2
agents:
  - id: "bot-a"
    token_secret: "T1"
  - id: "bot-b"
    token_secret: "T2"
services:
  - name: "shared-bank"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      daily_limit: 100
`))
	if err != nil {
		t.Fatalf("Parse shared multi-agent: %v", err)
	}
	st2, _ := OpenState("")
	eng2 := NewEngine(sharedCfg, st2)
	// bot-a spends 90 -> ALLOW; bot-a spends 20 -> DENY; bot-b spends 90 -> ALLOW (independent cap!).
	if r := eng2.EvaluateRequest(EvalInput{RequestID: "a1", AgentID: "bot-a", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":90}`)}); r.Decision != DecisionAllow {
		t.Fatalf("bot-a 90: %+v", r)
	}
	if r := eng2.EvaluateRequest(EvalInput{RequestID: "a2", AgentID: "bot-a", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":20}`)}); r.Decision != DecisionDeny || r.ReasonCode != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("bot-a 20 expected DAILY_LIMIT_EXCEEDED: %+v", r)
	}
	if r := eng2.EvaluateRequest(EvalInput{RequestID: "b1", AgentID: "bot-b", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":90}`)}); r.Decision != DecisionAllow {
		t.Fatalf("bot-b 90 should be independent of bot-a: %+v", r)
	}

	// 3. Schema rejects overlapping agents, undeclared agents, and agents without top-level config.
	invalidDocs := []string{
		`version: 1
services:
  - name: s1
    host: api.example.com
    agents: ["ghost"]
    methods: ["POST"]`,
		`version: 1
secrets:
  T1:
    from_env: T1
agents:
  - id: "bad|id"
    token_secret: "T1"
services:
  - name: s1
    host: api.example.com
    methods: ["POST"]`,
		`version: 1
secrets:
  T1:
    from_env: T1
agents:
  - id: "bot-a"
    token_secret: "T1"
services:
  - name: s1
    host: api.example.com
    agents: ["bot-a"]
    methods: ["POST"]
  - name: s2
    host: api.example.com
    methods: ["POST"]`,
	}
	for i, doc := range invalidDocs {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Fatalf("invalid multi-agent schema #%d unexpectedly passed", i)
		}
	}
}

func TestV030MultiCurrencyPerCurrencyLimitsAndReloadSafety(t *testing.T) {
	cfgCurLimits, err := Parse([]byte(`version: 1
services:
  - name: "fx-bank"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      currency: "currency"
    rules:
      allowed_currencies: ["USD", "EUR"]
      currency_limits:
        USD:
          auto_allow_max: 10000
          hard_deny_above: 50000
          daily_limit: 15000
        EUR:
          auto_allow_max: 8000
          hard_deny_above: 40000
          daily_limit: 12000
`))
	if err != nil {
		t.Fatalf("Parse currency_limits: %v", err)
	}
	st, _ := OpenState("")
	if err := st.BindEnforcedUnits(EnforcedServiceUnits(cfgCurLimits)); err != nil {
		t.Fatalf("BindEnforcedUnits: %v", err)
	}
	eng := NewEngine(cfgCurLimits, st)

	// $100 USD -> ALLOW (USD spend = 10000 / 15000)
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":100,"currency":"USD"}`)}); r.Decision != DecisionAllow || r.LedgerKey != "fx-bank|cur=USD" {
		t.Fatalf("USD 100: %+v", r)
	}
	// €80 EUR -> ALLOW (EUR spend = 8000 / 12000, strictly isolated from USD!)
	if r := eng.EvaluateRequest(EvalInput{RequestID: "e1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80,"currency":"EUR"}`)}); r.Decision != DecisionAllow || r.LedgerKey != "fx-bank|cur=EUR" {
		t.Fatalf("EUR 80: %+v", r)
	}
	// Another $60 USD -> 10000+6000 > 15000 -> DAILY_LIMIT_EXCEEDED!
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":60,"currency":"USD"}`)}); r.Decision != DecisionDeny || r.ReasonCode != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("USD 60 expected DAILY_LIMIT_EXCEEDED: %+v", r)
	}
	// BTC (not allowed) -> CURRENCY_DENIED!
	if r := eng.EvaluateRequest(EvalInput{RequestID: "b1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1,"currency":"BTC"}`)}); r.Decision != DecisionDeny || r.ReasonCode != "CURRENCY_DENIED" {
		t.Fatalf("BTC expected CURRENCY_DENIED: %+v", r)
	}
	// Missing currency -> CURRENCY_DENIED!
	if r := eng.EvaluateRequest(EvalInput{RequestID: "m1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1}`)}); r.Decision != DecisionDeny || r.ReasonCode != "CURRENCY_DENIED" {
		t.Fatalf("missing currency expected CURRENCY_DENIED: %+v", r)
	}

	// Reload attempting to switch fx-bank from currency_limits to single daily_limit
	// while active USD/EUR entries exist MUST be rejected (prevents silent cap reset!).
	cfgSingle, err := Parse([]byte(`version: 1
services:
  - name: "fx-bank"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      currency: "currency"
    rules:
      daily_limit: 15000
`))
	if err != nil {
		t.Fatalf("Parse single: %v", err)
	}
	if err := CheckReloadLedgerCompatibility(cfgCurLimits, cfgSingle, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("expected ErrIncompatibleLedgerUnit switching currency_limits -> single daily_limit with active spends, got %v", err)
	}
}

func TestV030MultiCurrencyExactFXCeilConversionAndHotReload(t *testing.T) {
	// Verify exact rational FX ceil rounding (zero float64 drift).
	jpyRate, err := ParseFXRate("0.0067")
	if err != nil {
		t.Fatalf("ParseFXRate: %v", err)
	}
	// 100 * 0.0067 = 0.67 -> ceil = 1 (never rounds down to 0!)
	if got, err := jpyRate.ConvertToBaseMinorCeil(100); err != nil || got != 1 {
		t.Fatalf("100 * 0.0067 ceil = (%d, %v), want (1, nil)", got, err)
	}
	// 10000 * 0.0067 = 67 exact -> 67
	if got, err := jpyRate.ConvertToBaseMinorCeil(10000); err != nil || got != 67 {
		t.Fatalf("10000 * 0.0067 = (%d, %v), want (67, nil)", got, err)
	}
	// Overflow check: MaxInt64 * 1.10 -> ErrAmountOverflow
	eurRate, _ := ParseFXRate("1.10")
	if _, err := eurRate.ConvertToBaseMinorCeil(math.MaxInt64); !errors.Is(err, ErrAmountOverflow) {
		t.Fatalf("expected ErrAmountOverflow for MaxInt64 * 1.10, got %v", err)
	}

	makeFXCfg := func(eurStr, baseCur string) *Config {
		cfg, err := Parse([]byte(`version: 1
services:
  - name: "global-wire"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      currency: "currency"
    rules:
      base_currency: "` + baseCur + `"
      fx_rates_to_base:
        USD: "1"
        EUR: "` + eurStr + `"
        JPY: "0.0067"
      auto_allow_max: 10000
      hard_deny_above: 50000
      daily_limit: 15000
`))
		if err != nil {
			t.Fatalf("Parse FX cfg: %v", err)
		}
		return cfg
	}

	cfg1 := makeFXCfg("1.10", "USD")
	st, _ := OpenState("")
	if err := st.BindEnforcedUnits(EnforcedServiceUnits(cfg1)); err != nil {
		t.Fatalf("BindEnforcedUnits: %v", err)
	}
	eng := NewEngine(cfg1, st)

	// €80 EUR -> 8000 * 1.10 = 8800 USD cents (<= 10000 auto_allow_max, daily=8800/15000) -> ALLOW!
	r1 := eng.EvaluateRequest(EvalInput{RequestID: "fx1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80,"currency":"EUR"}`)})
	if r1.Decision != DecisionAllow || r1.DailySpendAfter != 8800 {
		t.Fatalf("EUR 80 expected ALLOW with 8800 USD cents, got %+v", r1)
	}
	// €100 EUR -> 10000 * 1.10 = 11000 USD cents; 8800 + 11000 = 19800 > 15000 daily_limit -> DENY!
	r2 := eng.EvaluateRequest(EvalInput{RequestID: "fx2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":100,"currency":"EUR"}`)})
	if r2.Decision != DecisionDeny || r2.ReasonCode != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("EUR 100 expected DAILY_LIMIT_EXCEEDED, got %+v", r2)
	}
	// Unlisted GBP -> CURRENCY_DENIED!
	r3 := eng.EvaluateRequest(EvalInput{RequestID: "fx3", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":1,"currency":"GBP"}`)})
	if r3.Decision != DecisionDeny || r3.ReasonCode != "CURRENCY_DENIED" {
		t.Fatalf("GBP expected CURRENCY_DENIED, got %+v", r3)
	}

	// Updating EUR rate (1.10 -> 1.15) keeps base_currency=USD -> compatible hot reload!
	cfgUpdatedRate := makeFXCfg("1.15", "USD")
	if err := CheckReloadLedgerCompatibility(cfg1, cfgUpdatedRate, st); err != nil {
		t.Fatalf("updating FX rate within same base_currency should be reload-compatible, got %v", err)
	}
	// Changing base_currency USD -> EUR while active USD-base spends exist -> REJECTED!
	cfgChangedBase, err := Parse([]byte(`version: 1
services:
  - name: "global-wire"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      currency: "currency"
    rules:
      base_currency: "EUR"
      fx_rates_to_base:
        EUR: "1"
        USD: "0.91"
      daily_limit: 15000
`))
	if err != nil {
		t.Fatalf("Parse changed base: %v", err)
	}
	if err := CheckReloadLedgerCompatibility(cfg1, cfgChangedBase, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("expected ErrIncompatibleLedgerUnit changing base_currency USD->EUR, got %v", err)
	}
}

func TestV030GraphQLExtractionAndSmugglingDefenses(t *testing.T) {
	cfg, err := Parse([]byte(`version: 1
services:
  - name: "bank-graphql"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/graphql"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_operations: ["TransferFunds", "GetBalance"]
      amount: "variables.input.amount"
      amount_scale: 100
      payee: "variables.input.to"
      currency: "variables.input.currency"
      currency_default: "USD"
      require_amount: false
    rules:
      payee_denylist: ["attacker_*"]
      auto_allow_max: 10000
      hard_deny_above: 100000
      daily_limit: 50000
  - name: "readonly-graphql"
    host: "ro.bank.example.com"
    port: 443
    path_prefix: "/graphql"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_deny_mutations: true
`))
	if err != nil {
		t.Fatalf("Parse GraphQL cfg: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)

	// 1. Valid parameterized mutation ($50 -> vendor_ok) -> ALLOW!
	validMut := `{"operationName":"TransferFunds","query":"# legit comment\nmutation TransferFunds($input: TransferInput!) { transfer(input: $input) { id status } }","variables":{"input":{"amount":50,"to":"vendor_ok","currency":"USD"}}}`
	r1 := eng.EvaluateRequest(EvalInput{RequestID: "g1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(validMut)})
	if r1.Decision != DecisionAllow || r1.Intent.GraphQLOperation != "TransferFunds" || r1.Intent.GraphQLType != "mutation" || *r1.Intent.AmountMinor != 5000 {
		t.Fatalf("valid GraphQL mutation failed: %+v", r1)
	}

	// 2. Valid $250 mutation -> ESCALATE!
	bigMut := `{"operationName":"TransferFunds","query":"mutation TransferFunds($input: TransferInput!) { transfer(input: $input) { id } }","variables":{"input":{"amount":250,"to":"vendor_ok"}}}`
	r2 := eng.EvaluateRequest(EvalInput{RequestID: "g2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(bigMut)})
	if r2.Decision != DecisionEscalate || r2.ReasonCode != "AMOUNT_REQUIRES_APPROVAL" {
		t.Fatalf("$250 mutation expected ESCALATE, got %+v", r2)
	}

	// 3. Spoofed operationName ("GetBalance" in JSON while query is "mutation TransferFunds") -> PAYLOAD_INVALID!
	spoofOp := `{"operationName":"GetBalance","query":"mutation TransferFunds($input: TransferInput!) { transfer(input: $input) { id } }","variables":{"input":{"amount":10,"to":"vendor_ok"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "g3", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(spoofOp)}); r.Decision != DecisionDeny || r.ReasonCode != "PAYLOAD_INVALID" {
		t.Fatalf("spoofed operationName should be rejected: %+v", r)
	}

	// 4. Unlisted operation -> GRAPHQL_OPERATION_DENIED!
	unlistedOp := `{"operationName":"DeleteAccount","query":"mutation DeleteAccount { deleteAccount { ok } }"}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "g4", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(unlistedOp)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_OPERATION_DENIED" {
		t.Fatalf("unlisted operation expected GRAPHQL_OPERATION_DENIED: %+v", r)
	}

	// 5. Aliased batched mutation smuggling (2 transfers in 1 mutation) -> GRAPHQL_BATCH_MUTATION_DENIED!
	batchedMut := `{"operationName":"TransferFunds","query":"mutation TransferFunds($input: TransferInput!) { a: transfer(input: $input) { id } b: transfer(input: $input) { id } }","variables":{"input":{"amount":50,"to":"vendor_ok"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "g5", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(batchedMut)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_BATCH_MUTATION_DENIED" {
		t.Fatalf("batched aliased mutation expected GRAPHQL_BATCH_MUTATION_DENIED: %+v", r)
	}

	// 6. Root fragment spread smuggling -> GRAPHQL_BATCH_MUTATION_DENIED!
	fragMut := `{"operationName":"TransferFunds","query":"fragment Hidden on Mutation { transfer(input: $input) { id } } mutation TransferFunds($input: TransferInput!) { ...Hidden }","variables":{"input":{"amount":50,"to":"vendor_ok"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "g6", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(fragMut)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_BATCH_MUTATION_DENIED" {
		t.Fatalf("root fragment mutation expected GRAPHQL_BATCH_MUTATION_DENIED: %+v", r)
	}

	// 7. Inline literal smuggling (innocent variables alongside literal 9999999 in query!) -> GRAPHQL_INLINE_LITERAL_DENIED!
	inlineLit := `{"operationName":"TransferFunds","query":"mutation TransferFunds($input: TransferInput!) { transfer(amount: 9999999, to: \"attacker_1\") { id } }","variables":{"input":{"amount":50,"to":"vendor_ok"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "g7", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(inlineLit)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_INLINE_LITERAL_DENIED" {
		t.Fatalf("inline literal mutation expected GRAPHQL_INLINE_LITERAL_DENIED: %+v", r)
	}

	// 8. Variable default value smuggling ($amt: Int = 9999999) -> GRAPHQL_INLINE_LITERAL_DENIED!
	varDefaultSmug := `{"operationName":"TransferFunds","query":"mutation TransferFunds($amt: Int = 9999999) { transfer(amount: $amt) { id } }","variables":{"input":{"amount":50,"to":"vendor_ok"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "g8", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(varDefaultSmug)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_INLINE_LITERAL_DENIED" {
		t.Fatalf("variable default literal expected GRAPHQL_INLINE_LITERAL_DENIED: %+v", r)
	}

	// 9. Read-only GraphQL endpoint: shorthand query allowed, mutation & subscription denied!
	if r := eng.EvaluateRequest(EvalInput{RequestID: "ro1", Method: "POST", Host: "ro.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(`{"query":"{ balance { amount } }"}`)}); r.Decision != DecisionAllow {
		t.Fatalf("read-only shorthand query failed: %+v", r)
	}
	if r := eng.EvaluateRequest(EvalInput{RequestID: "ro2", Method: "POST", Host: "ro.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(`{"query":"mutation { wipeAll }"}`)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_OPERATION_DENIED" {
		t.Fatalf("read-only mutation expected GRAPHQL_OPERATION_DENIED: %+v", r)
	}
	// JSON batch array rejected!
	if r := eng.EvaluateRequest(EvalInput{RequestID: "ro3", Method: "POST", Host: "ro.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(`[{"query":"{ balance }"}]`)}); r.Decision != DecisionDeny || r.ReasonCode != "PAYLOAD_INVALID" {
		t.Fatalf("GraphQL JSON batch array should fail closed: %+v", r)
	}

	// Suppress unused time import check if needed.
	_ = time.UTC
}
