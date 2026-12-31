package policy

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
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
      allowed_currencies: ["USD"]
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
      graphql_root_fields: ["transfer", "balance"]
      amount: "args.input.amount"
      amount_scale: 100
      payee: "args.input.to"
      currency: "args.input.currency"
      currency_default: "USD"
      require_amount: false
    rules:
      allowed_currencies: ["USD"]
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

func TestV030P001WriteBoundaryRejectsStaleLedgerModeSwitch(t *testing.T) {
	const unitSingle = "fmt=json|amt=amount|scale=1|cur=currency|curdef="
	const unitUSD = unitSingle + "|curval=USD"

	singleSpec := map[string]ServiceLedgerSpec{
		"orders": {
			HasDailyLimit:    true,
			PerCurrency:      false,
			PerAgent:         false,
			EnforceAgentMode: true,
			ScopeUnits:       map[string]string{"orders": unitSingle},
		},
	}
	perCurSpec := map[string]ServiceLedgerSpec{
		"orders": {
			HasDailyLimit:    true,
			PerCurrency:      true,
			PerAgent:         false,
			EnforceAgentMode: true,
			ScopeUnits:       map[string]string{"orders|cur=USD": unitUSD},
		},
	}

	// Direction 1: single -> currency_limits on empty ledger; stale single write MUST fail!
	st1, err := OpenState(filepath.Join(t.TempDir(), "s1.json"))
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st1.Close() }()
	if err := st1.BindEnforcedSpecs(singleSpec); err != nil {
		t.Fatalf("bind single: %v", err)
	}
	if err := st1.BindEnforcedSpecs(perCurSpec); err != nil {
		t.Fatalf("reload empty ledger to per-currency: %v", err)
	}
	if _, _, ok, err := st1.ReserveDailySpendWithUnit("orders", "stale-single", unitSingle, 80, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) || ok {
		t.Fatalf("V030-P0-01 REGRESSION (single->perCur): stale single write succeeded: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := st1.ReserveDailySpendWithUnit("orders|cur=USD", "new-usd", unitUSD, 30, 100); err != nil || !ok {
		t.Fatalf("new USD reserve failed: ok=%v err=%v", ok, err)
	}

	// Direction 2: currency_limits -> single on empty ledger; stale USD write MUST fail!
	st2, err := OpenState(filepath.Join(t.TempDir(), "s2.json"))
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if err := st2.BindEnforcedSpecs(perCurSpec); err != nil {
		t.Fatalf("bind perCur: %v", err)
	}
	if err := st2.BindEnforcedSpecs(singleSpec); err != nil {
		t.Fatalf("reload empty ledger to single: %v", err)
	}
	if _, _, ok, err := st2.ReserveDailySpendWithUnit("orders|cur=USD", "stale-usd", unitUSD, 80, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) || ok {
		t.Fatalf("V030-P0-01 REGRESSION (perCur->single): stale USD write succeeded: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := st2.ReserveDailySpendWithUnit("orders", "new-single", unitSingle, 30, 100); err != nil || !ok {
		t.Fatalf("new single reserve failed: ok=%v err=%v", ok, err)
	}
}

func TestV030P102AgentModeTransitionFailClosed(t *testing.T) {
	cfgAnon, err := Parse([]byte(`version: 1
services:
  - name: "bank"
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
      max_requests_per_minute: 2
`))
	if err != nil {
		t.Fatalf("Parse anon: %v", err)
	}
	cfgMulti, err := Parse([]byte(`version: 1
secrets:
  T1:
    from_env: T1
agents:
  - id: "bot-a"
    token_secret: "T1"
services:
  - name: "bank"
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
      max_requests_per_minute: 2
`))
	if err != nil {
		t.Fatalf("Parse multi: %v", err)
	}

	// 1. Active anonymous spend blocks switching to multi-agent mode!
	st1, _ := OpenState("")
	_ = st1.BindEnforcedSpecs(EnforcedLedgerSpecs(cfgAnon))
	eng1 := NewEngine(cfgAnon, st1)
	if r := eng1.EvaluateRequest(EvalInput{RequestID: "a1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80}`)}); r.Decision != DecisionAllow {
		t.Fatalf("anon 80 failed: %+v", r)
	}
	if err := CheckReloadLedgerCompatibility(cfgAnon, cfgMulti, st1); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V030-P1-02 REGRESSION: anon->multi with active spend should fail closed, got %v", err)
	}

	// 2. Active multi-agent spend blocks switching back to anonymous mode!
	st2, _ := OpenState("")
	_ = st2.BindEnforcedSpecs(EnforcedLedgerSpecs(cfgMulti))
	eng2 := NewEngine(cfgMulti, st2)
	if r := eng2.EvaluateRequest(EvalInput{RequestID: "m1", AgentID: "bot-a", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80}`)}); r.Decision != DecisionAllow {
		t.Fatalf("multi 80 failed: %+v", r)
	}
	if err := CheckReloadLedgerCompatibility(cfgMulti, cfgAnon, st2); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V030-P1-02 REGRESSION: multi->anon with active spend should fail closed, got %v", err)
	}

	// 3. Active velocity window (without spend) also blocks principal mode switch!
	st3, _ := OpenState("")
	_ = st3.BindEnforcedSpecs(EnforcedLedgerSpecs(cfgAnon))
	if ok, err := st3.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
		t.Fatalf("vel: ok=%v err=%v", ok, err)
	}
	if err := CheckReloadLedgerCompatibility(cfgAnon, cfgMulti, st3); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V030-P1-02 REGRESSION: anon->multi with active RPM window should fail closed, got %v", err)
	}
}

func TestV030P103MultiCurrencySharedLimitRejectedAndSingleAllowCurTracked(t *testing.T) {
	// 1. Multiple allowed_currencies, omitted allowed_currencies, or empty allowed_currencies
	// with dynamic extract.currency + numeric amount rules MUST fail Parse for both JSON and Form!
	rejectDocs := []struct {
		name string
		doc  string
	}{
		{
			name: "multi_allowed_json",
			doc: `version: 1
services:
  - name: "mixed"
    host: "api.bank.example.com"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      currency: "currency"
    rules:
      allowed_currencies: ["USD", "EUR"]
      daily_limit: 100`,
		},
		{
			name: "omitted_allowed_json_with_default",
			doc: `version: 1
services:
  - name: "fee"
    host: "api.bank.example.com"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      currency: "currency"
      currency_default: "USD"
    rules:
      daily_limit: 100`,
		},
		{
			name: "empty_allowed_form_with_default",
			doc: `version: 1
services:
  - name: "fee-form"
    host: "api.stripe.com"
    methods: ["POST"]
    extract:
      format: form
      amount: "amount"
      currency: "currency"
      currency_default: "USD"
    rules:
      allowed_currencies: []
      daily_limit: 100`,
		},
	}
	for _, tc := range rejectDocs {
		if _, err := Parse([]byte(tc.doc)); err == nil {
			t.Fatalf("V030-P1-03 REGRESSION (%s): dynamic currency without accounting mode passed Parse", tc.name)
		}
	}

	// 1b. Fixed currency_default WITHOUT dynamic extract.currency remains valid,
	// and changing currency_default USD->EUR fails closed on reload/restart!
	makeFixedDefault := func(cur string) *Config {
		c, err := Parse([]byte(`version: 1
services:
  - name: "fixed-refunds"
    host: "api.stripe.com"
    port: 443
    path_prefix: "/v1/refunds"
    methods: ["POST"]
    extract:
      format: form
      amount: "amount"
      amount_scale: 1
      currency_default: "` + cur + `"
    rules:
      daily_limit: 100
`))
		if err != nil {
			t.Fatalf("Parse fixed default %s: %v", cur, err)
		}
		return c
	}
	fixedUSD := makeFixedDefault("USD")
	fixedEUR := makeFixedDefault("EUR")
	stFixed, _ := OpenState("")
	_ = stFixed.BindEnforcedSpecs(EnforcedLedgerSpecs(fixedUSD))
	if r := NewEngine(fixedUSD, stFixed).EvaluateRequest(EvalInput{RequestID: "f1", Method: "POST", Host: "api.stripe.com", Port: 443, UseTLS: true, Path: "/v1/refunds", Body: []byte("amount=40")}); r.Decision != DecisionAllow {
		t.Fatalf("fixed default USD expected ALLOW: %+v", r)
	}
	if err := CheckReloadLedgerCompatibility(fixedUSD, fixedEUR, stFixed); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("changing fixed currency_default USD->EUR must fail closed, got %v", err)
	}

	// 2. Single allowed_currencies ["USD"] -> ["EUR"] reload with active USD spend MUST fail closed,
	// and non-USD requests MUST be denied (never mixed into the USD bucket)!
	makeSingle := func(cur string) *Config {
		c, err := Parse([]byte(`version: 1
services:
  - name: "onecur"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency: "currency"
    rules:
      allowed_currencies: ["` + cur + `"]
      daily_limit: 100
`))
		if err != nil {
			t.Fatalf("Parse %s: %v", cur, err)
		}
		return c
	}
	cfgUSD := makeSingle("USD")
	cfgEUR := makeSingle("EUR")
	st, _ := OpenState("")
	_ = st.BindEnforcedSpecs(EnforcedLedgerSpecs(cfgUSD))
	eng := NewEngine(cfgUSD, st)
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":40,"currency":"USD"}`)}); r.Decision != DecisionAllow {
		t.Fatalf("USD 40: %+v", r)
	}
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":50,"currency":"EUR"}`)}); r.Decision != DecisionDeny || r.ReasonCode != "CURRENCY_DENIED" {
		t.Fatalf("V030-P1-03 REGRESSION: EUR request on USD-only service was not denied: %+v", r)
	}
	if err := CheckReloadLedgerCompatibility(cfgUSD, cfgEUR, st); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V030-P1-03 REGRESSION: changing single allowed_currencies USD->EUR bypassed unit check: %v", err)
	}

	// 3. Verbatim repository Stripe template (examples/policies/stripe.yaml):
	// 40 USD + 50 EUR Form transfers MUST NEVER sum to a mixed 90 ledger entry!
	stripeCfg, err := LoadFile(filepath.Join("..", "..", "examples", "policies", "stripe.yaml"))
	if err != nil {
		t.Fatalf("LoadFile examples/policies/stripe.yaml: %v", err)
	}
	stripeStatePath := filepath.Join(t.TempDir(), "stripe-state.json")
	stripeSt, err := OpenState(stripeStatePath)
	if err != nil {
		t.Fatalf("OpenState stripe: %v", err)
	}
	if err := stripeSt.BindEnforcedSpecs(EnforcedLedgerSpecs(stripeCfg)); err != nil {
		t.Fatalf("BindEnforcedSpecs stripe: %v", err)
	}
	stripeEng := NewEngine(stripeCfg, stripeSt)
	rUSD := stripeEng.EvaluateRequest(EvalInput{
		RequestID: "st-1", Method: "POST", Host: "api.stripe.com", Port: 443, UseTLS: true,
		Path: "/v1/transfers", Body: []byte("amount=40&currency=USD&destination=acct_trusted_1"),
	})
	if rUSD.Decision != DecisionAllow || rUSD.SpendReserveID == "" {
		t.Fatalf("Stripe USD 40 expected ALLOW: %+v", rUSD)
	}
	_ = stripeSt.MarkDispatched(rUSD.LedgerKey, rUSD.SpendReserveID)
	_ = stripeSt.MarkCommitted(rUSD.LedgerKey, rUSD.SpendReserveID)

	rEUR := stripeEng.EvaluateRequest(EvalInput{
		RequestID: "st-2", Method: "POST", Host: "api.stripe.com", Port: 443, UseTLS: true,
		Path: "/v1/transfers", Body: []byte("amount=50&currency=EUR&destination=acct_trusted_1"),
	})
	if rEUR.Decision != DecisionDeny || rEUR.ReasonCode != "CURRENCY_DENIED" {
		t.Fatalf("V030-P1-03 REGRESSION: unmodified stripe.yaml allowed EUR into USD bucket: %+v", rEUR)
	}
	_ = stripeSt.Close()

	reopenedStripe, err := OpenState(stripeStatePath)
	if err != nil {
		t.Fatalf("reopen stripe state: %v", err)
	}
	defer func() { _ = reopenedStripe.Close() }()
	if err := reopenedStripe.BindEnforcedSpecs(EnforcedLedgerSpecs(stripeCfg)); err != nil {
		t.Fatalf("rebind stripe state: %v", err)
	}
	if got := reopenedStripe.DailySpendSnapshot("stripe-transfers-create"); got != 40 {
		t.Fatalf("V030-P1-03 REGRESSION: stripe-transfers-create spend=%d, want 40 (never mixed 90)", got)
	}

	// 4. Upgrading an older v0.2.0 state entry tagged without "|allowcur=USD" MUST
	// fail closed rather than silently re-interpreting potentially mixed history as USD!
	oldStatePath := filepath.Join(t.TempDir(), "v020-mixed.json")
	now := time.Now().UnixNano()
	oldJSON := fmt.Sprintf(`{"version":2,"spends":{"stripe-transfers-create":[{"id":"old1","status":"committed","ts":%d,"committed_at":%d,"amount_minor":90,"unit":"fmt=form|amt=amount|scale=1|cur=currency|curdef=USD"}]}}`, now, now)
	if err := os.WriteFile(oldStatePath, []byte(oldJSON), 0o600); err != nil {
		t.Fatalf("write old v0.2.0 state: %v", err)
	}
	oldSt, err := OpenState(oldStatePath)
	if err != nil {
		t.Fatalf("OpenState old v0.2.0: %v", err)
	}
	defer func() { _ = oldSt.Close() }()
	if err := oldSt.BindEnforcedSpecs(EnforcedLedgerSpecs(stripeCfg)); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("V030-P1-03 REGRESSION: legacy v0.2.0 dynamic-currency unit without allowcur must fail closed on startup, got %v", err)
	}
}

func TestV030P104MixedMigrationPreflightZeroSideEffects(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	// Seed 1 untagged legacy entry on "svc-legacy" AND 1 tagged entry on "svc-tagged" under single-currency.
	id1, _, ok, err := st.ReserveDailySpend("svc-legacy", "r1", 50, 100)
	if err != nil || !ok {
		t.Fatalf("seed legacy: %v", err)
	}
	_ = st.MarkDispatched("svc-legacy", id1)
	_ = st.MarkCommitted("svc-legacy", id1)

	const unit1 = "fmt=json|amt=amount|scale=1|cur=currency|curdef=USD"
	id2, _, ok, err := st.ReserveDailySpendWithUnit("svc-tagged", "r2", unit1, 40, 100)
	if err != nil || !ok {
		t.Fatalf("seed tagged: %v", err)
	}
	_ = st.MarkDispatched("svc-tagged", id2)
	_ = st.MarkCommitted("svc-tagged", id2)
	_ = st.Close()

	beforeBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read before: %v", err)
	}

	// Target config: svc-legacy matches unit1, BUT svc-tagged switched to per-currency (incompatible!).
	reopened, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	mixedSpecs := map[string]ServiceLedgerSpec{
		"svc-legacy": {
			HasDailyLimit:    true,
			PerCurrency:      false,
			PerAgent:         false,
			EnforceAgentMode: true,
			ScopeUnits:       map[string]string{"svc-legacy": unit1},
		},
		"svc-tagged": {
			HasDailyLimit:    true,
			PerCurrency:      true, // incompatible with bare "svc-tagged"!
			PerAgent:         false,
			EnforceAgentMode: true,
			ScopeUnits:       map[string]string{"svc-tagged|cur=USD": unit1 + "|curval=USD"},
		},
	}
	pm, err := reopened.MigrateLegacyUnitsWithSpecs(mixedSpecs)
	if !errors.Is(err, ErrIncompatibleLedgerUnit) || pm != nil {
		t.Fatalf("V030-P1-04 REGRESSION: mixed incompatible migration should fail preflight, got pm=%+v err=%v", pm, err)
	}
	if reopened.PendingMigration() != nil {
		t.Fatalf("PendingMigration should remain nil after preflight rejection")
	}
	afterBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read after: %v", err)
	}
	if string(beforeBytes) != string(afterBytes) {
		t.Fatalf("V030-P1-04 REGRESSION: failed migration modified state.json on disk!")
	}
}

func TestV030P105AndP209GraphQLVariableBindingDirectivesAndVariablesObject(t *testing.T) {
	// Reject legacy client-variable-name GraphQL extraction (variables.*) AND missing graphql_root_fields (V030-P1-05)!
	if _, err := Parse([]byte(`version: 1
services:
  - name: "legacy-vars-gql"
    host: "api.bank.example.com"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_root_fields: ["transfer"]
      amount: "variables.input.amount"
    rules:
      auto_allow_max: 100
`)); err == nil {
		t.Fatal("V030-P1-05 REGRESSION: GraphQL extract.amount='variables.*' must be rejected in favor of schema-bound 'args.*'")
	}
	if _, err := Parse([]byte(`version: 1
services:
  - name: "missing-root-field-gql"
    host: "api.bank.example.com"
    methods: ["POST"]
    extract:
      format: graphql
      amount: "args.input.amount"
    rules:
      auto_allow_max: 100
`)); err == nil {
		t.Fatal("V030-P1-05 REGRESSION: financially-inspected GraphQL policy without graphql_root_fields must fail Parse")
	}

	cfg, err := Parse([]byte(`version: 1
services:
  - name: "gql-strict"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/graphql"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_operations: ["TransferFunds"]
      graphql_root_fields: ["transfer"]
      amount: "args.input.amount"
      amount_scale: 100
      payee: "args.input.to"
      currency: "args.input.currency"
      currency_default: "USD"
    rules:
      allowed_currencies: ["USD"]
      auto_allow_max: 10000
      hard_deny_above: 100000
  - name: "gql-ro"
    host: "ro.bank.example.com"
    port: 443
    path_prefix: "/graphql"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_deny_mutations: true
`))
	if err != nil {
		t.Fatalf("Parse strict GraphQL: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)

	// 1. Variable definition directive with string argument (@meta(tag: "v2")) + extra client variable ($idem) -> ALLOWED (V030-P2-09)!
	withDirective := `{"operationName":"TransferFunds","query":"mutation TransferFunds($input: TransferInput! @meta(tag: \"v2\"), $idem: String) { aliasTx: transfer(input: $input, idempotencyKey: $idem) { id } }","variables":{"input":{"amount":50,"to":"vendor_ok","currency":"USD"},"idem":"k1"}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "d1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(withDirective)}); r.Decision != DecisionAllow {
		t.Fatalf("V030-P2-09 REGRESSION: variable directive with string arg rejected valid mutation: %+v", r)
	}

	// 2. Unbound argument path (transfer takes $other under renamed arg payload instead of input) -> GRAPHQL_VARIABLE_UNBOUND (V030-P1-05)!
	unbound := `{"operationName":"TransferFunds","query":"mutation TransferFunds($input: TransferInput!, $other: TransferInput!) { transfer(payload: $other) { id } }","variables":{"input":{"amount":50,"to":"vendor_ok"},"other":{"amount":9999999,"to":"attacker"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "d2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(unbound)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_VARIABLE_UNBOUND" {
		t.Fatalf("V030-P1-05 REGRESSION: unbound argument path was not rejected: %+v", r)
	}

	// 3. Aliased wrong root field (transfer: drainAll(...)) rejected by graphql_root_fields!
	wrongRoot := `{"operationName":"TransferFunds","query":"mutation TransferFunds($input: TransferInput!) { transfer: drainAll(input: $input) { id } }","variables":{"input":{"amount":50,"to":"vendor_ok"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "d3", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(wrongRoot)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_OPERATION_DENIED" {
		t.Fatalf("wrong root field should be rejected by graphql_root_fields: %+v", r)
	}

	// 4. Non-object "variables" on read-only GraphQL endpoint -> PAYLOAD_INVALID (V030-P2-09)!
	for _, badVars := range []string{`"variables":"oops"`, `"variables":123`, `"variables":[1,2]`} {
		body := `{"query":"{ balance }",` + badVars + `}`
		if r := eng.EvaluateRequest(EvalInput{RequestID: "d4", Method: "POST", Host: "ro.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(body)}); r.Decision != DecisionDeny || r.ReasonCode != "PAYLOAD_INVALID" {
			t.Fatalf("V030-P2-09 REGRESSION: non-object %s accepted: %+v", badVars, r)
		}
	}

	// 5. Duplicate argument names / duplicate input-object fields rejected fail-closed!
	dupArg := `{"operationName":"TransferFunds","query":"mutation TransferFunds($a: TransferInput!, $b: TransferInput!) { transfer(input: $a, input: $b) { id } }","variables":{"a":{"amount":10,"to":"vendor_ok"},"b":{"amount":999999,"to":"attacker"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "d5", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(dupArg)}); r.Decision != DecisionDeny {
		t.Fatalf("duplicate GraphQL argument should be denied: %+v", r)
	}
}

func TestV030P105GraphQLArgContractClientUpgradeCompatibility(t *testing.T) {
	// Schema-bound args.<path> contract survives client codegen variable renaming
	// ($input -> $v0) and input-object refactoring ({ amount: $a, to: $p }) while
	// defeating decoy variables and rejecting schema drift (V030-P1-05).
	cfg, err := Parse([]byte(`version: 1
services:
  - name: "gql-args"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/graphql"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_root_fields: ["transfer"]
      amount: "args.input.amount"
      amount_scale: 100
      payee: "args.input.to"
      currency: "args.input.currency"
      currency_default: "USD"
    rules:
      allowed_currencies: ["USD"]
      auto_allow_max: 10000
      hard_deny_above: 100000
      payee_denylist: ["attacker_*"]
`))
	if err != nil {
		t.Fatalf("Parse args.<path> GraphQL policy: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)

	// Client v1: standard $input variable
	v1 := `{"operationName":"PayV1","query":"mutation PayV1($input: TransferInput!) { transfer(input: $input) { id } }","variables":{"input":{"amount":50,"to":"vendor_1","currency":"USD"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(v1)}); r.Decision != DecisionAllow {
		t.Fatalf("client v1 expected ALLOW: %+v", r)
	}

	// Client v2: codegen renamed $input -> $v0 (must keep working seamlessly!)
	v2 := `{"operationName":"PayV2","query":"mutation PayV2($v0: TransferInput!) { transfer(input: $v0) { id } }","variables":{"v0":{"amount":50,"to":"vendor_1","currency":"USD"}}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(v2)}); r.Decision != DecisionAllow {
		t.Fatalf("client v2 codegen variable rename expected ALLOW: %+v", r)
	}

	// Client v3: expanded input object literal { amount: $a, to: $p, currency: $c }
	v3 := `{"operationName":"PayV3","query":"mutation PayV3($a: Int!, $p: String!, $c: String!) { transfer(input: { amount: $a, to: $p, currency: $c }) { id } }","variables":{"a":50,"p":"vendor_1","c":"USD"}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u3", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(v3)}); r.Decision != DecisionAllow {
		t.Fatalf("client v3 expanded input object expected ALLOW: %+v", r)
	}

	// Client v4 (paired prior + current objects, aliased root field):
	// historical variable $input moved to `prior: $input` (27, "prior") while
	// current business payload is `input: $current` (31, "sample"). args.input.*
	// MUST deterministically inspect (3100 minor, "sample") from the current input object!
	v4Dual := `{"operationName":"PayV4","query":"mutation PayV4($input: TransferInput!, $current: TransferInput!) { aliased: transfer(prior: $input, input: $current) { id } }","variables":{"input":{"amount":27,"to":"prior","currency":"USD"},"current":{"amount":31,"to":"sample","currency":"USD"}}}`
	r4 := eng.EvaluateRequest(EvalInput{RequestID: "u4-dual", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(v4Dual)})
	if r4.Decision != DecisionAllow || r4.Intent == nil || r4.Intent.AmountMinor == nil || *r4.Intent.AmountMinor != 3100 || r4.Intent.Payee != "sample" {
		t.Fatalf("V030-P1-05 REGRESSION: dual prior+current mutation did not bind to current input (3100, sample): %+v", r4)
	}

	// Decoy variable in memo:$decoy while real input.amount=$real (9999 > hard_deny_above) -> HARD_AMOUNT_LIMIT_EXCEEDED!
	decoy := `{"operationName":"PayDecoy","query":"mutation PayDecoy($decoy: Int!, $real: Int!, $p: String!) { transfer(memo: $decoy, input: { amount: $real, to: $p }) { id } }","variables":{"decoy":10,"real":9999,"p":"vendor_1"}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u4", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(decoy)}); r.Decision != DecisionDeny || r.ReasonCode != "HARD_AMOUNT_LIMIT_EXCEEDED" {
		t.Fatalf("V030-P1-05 REGRESSION: decoy variable fooled args.<path> resolution: %+v", r)
	}

	// Schema drift: input.amount renamed to input.valueMinor -> GRAPHQL_VARIABLE_UNBOUND (fail-closed!)
	drift := `{"operationName":"PayDrift","query":"mutation PayDrift($a: Int!, $p: String!) { transfer(input: { valueMinor: $a, to: $p }) { id } }","variables":{"a":50,"p":"vendor_1"}}`
	if r := eng.EvaluateRequest(EvalInput{RequestID: "u5", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/graphql", Body: []byte(drift)}); r.Decision != DecisionDeny || r.ReasonCode != "GRAPHQL_VARIABLE_UNBOUND" {
		t.Fatalf("V030-P1-05 REGRESSION: schema drift did not fail closed with GRAPHQL_VARIABLE_UNBOUND: %+v", r)
	}

	// Verify repository multi-agent-gateway.yaml GraphQL service pins graphql_root_fields & args.*!
	gwCfg, err := LoadFile(filepath.Join("..", "..", "examples", "policies", "multi-agent-gateway.yaml"))
	if err != nil {
		t.Fatalf("LoadFile multi-agent-gateway.yaml: %v", err)
	}
	foundGQL := false
	for _, svc := range gwCfg.Services {
		if svc.Name == "treasury-graphql" {
			foundGQL = true
			if len(svc.Extract.GraphQLRootFields) == 0 || !strings.HasPrefix(svc.Extract.Amount, "args.") || !strings.HasPrefix(svc.Extract.Payee, "args.") {
				t.Fatalf("multi-agent-gateway.yaml treasury-graphql must pin graphql_root_fields and args.*: %+v", svc.Extract)
			}
		}
	}
	if !foundGQL {
		t.Fatal("treasury-graphql not found in examples/policies/multi-agent-gateway.yaml")
	}
}

func TestV030P001StaleWriteRejectedWhenServiceUnboundOrRemoved(t *testing.T) {
	st, _ := OpenState("")
	unit := "fmt=json|amt=amount|scale=1|cur=|curdef=USD"
	if err := st.BindEnforcedSpecs(map[string]ServiceLedgerSpec{
		"orders": {
			HasDailyLimit:    true,
			HasVelocity:      true,
			EnforceAgentMode: true,
			ScopeUnits:       map[string]string{"orders": unit},
		},
	}); err != nil {
		t.Fatalf("BindEnforcedSpecs v1: %v", err)
	}
	// Reload removes "orders" (or switches it to shadow) while empty.
	if err := st.BindEnforcedSpecs(map[string]ServiceLedgerSpec{}); err != nil {
		t.Fatalf("BindEnforcedSpecs empty: %v", err)
	}
	if _, _, _, err := st.ReserveDailySpendWithUnit("orders", "stale-r", unit, 50, 100); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("expected ErrIncompatibleLedgerUnit for stale spend reservation after service unbound, got %v", err)
	}
	if _, err := st.CheckAndRecordVelocity("orders", 5); !errors.Is(err, ErrIncompatibleLedgerUnit) {
		t.Fatalf("expected ErrIncompatibleLedgerUnit for stale velocity write after service unbound, got %v", err)
	}
}

func TestV030P202HMACConfigCollisionValidation(t *testing.T) {
	badConfigs := []string{
		// Case-insensitive header vs nonce_header collision
		`version: 1
secrets:
  S:
    from_env: S
services:
  - name: s
    host: api.example.com
    methods: ["POST"]
    sign:
      type: hmac
      secret: S
      header: X-Signature
      nonce_header: x-signature
      payload_template: "{{nonce}}{{method}}"`,
		// Query param vs timestamp_query_param collision
		`version: 1
secrets:
  S:
    from_env: S
services:
  - name: s
    host: api.example.com
    methods: ["POST"]
    sign:
      type: hmac
      secret: S
      query_param: sig
      timestamp_query_param: sig
      payload_template: "{{query}}"`,
		// {{ nonce }} without nonce_header
		`version: 1
secrets:
  S:
    from_env: S
services:
  - name: s
    host: api.example.com
    methods: ["POST"]
    sign:
      type: hmac
      secret: S
      header: X-Signature
      payload_template: "{{ nonce }}{{method}}"`,
	}
	for i, doc := range badConfigs {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Fatalf("V030-P2-02 REGRESSION: invalid HMAC config #%d passed Parse", i)
		}
	}
}

func TestV030P204ShadowFirstCreationAcrossCompatibleReload(t *testing.T) {
	// Test all 4 shapes: service, agent, currency, agent+currency!
	cfgAgentCur, err := Parse([]byte(`version: 1
secrets:
  T1:
    from_env: T1
agents:
  - id: "bot-a"
    token_secret: "T1"
services:
  - name: "sh-svc"
    host: "api.bank.example.com"
    port: 443
    enforcement: shadow
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency: "currency"
    rules:
      currency_limits:
        USD:
          daily_limit: 100
`))
	if err != nil {
		t.Fatalf("Parse shadow: %v", err)
	}
	st, _ := OpenState("")
	eng1 := NewEngine(cfgAgentCur, st)
	// Reload BEFORE any request has ever created the composite shadow bucket!
	eng2 := NewEngineWithCarryover(cfgAgentCur, st, eng1)

	// Old engine lazily creates bucket and records 80 -> ALLOW!
	r1 := eng1.EvaluateRequest(EvalInput{RequestID: "r1", AgentID: "bot-a", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":80,"currency":"USD"}`)})
	if r1.ShadowWouldDecision != DecisionAllow {
		t.Fatalf("r1 expected would ALLOW: %+v", r1)
	}
	// New engine records 30 -> MUST share the same window (80+30 > 100 -> would DENY)!
	r2 := eng2.EvaluateRequest(EvalInput{RequestID: "r2", AgentID: "bot-a", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/transfer", Body: []byte(`{"amount":30,"currency":"USD"}`)})
	if r2.ShadowWouldDecision != DecisionDeny || r2.ShadowWouldReason != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("V030-P2-04 REGRESSION: shadow first creation split across compatible reload: %+v", r2)
	}
}

func TestV030P210CompositeLedgerBindingLinearPerformance(t *testing.T) {
	st, _ := OpenState("")
	specs := make(map[string]ServiceLedgerSpec, 1024)
	for i := 0; i < 1024; i++ {
		svc := fmt.Sprintf("svc-%04d", i)
		unit := "fmt=json|amt=amount|scale=1|cur=|curdef=USD"
		specs[svc] = ServiceLedgerSpec{
			HasDailyLimit:    true,
			PerAgent:         true,
			EnforceAgentMode: true,
			ScopeUnits:       map[string]string{svc: unit},
		}
		if _, _, ok, err := st.ReserveDailySpendWithUnit(FormatLedgerKey(svc, "bot-1", ""), "r", unit, 10, 1000); err != nil || !ok {
			t.Fatalf("seed %s: ok=%v err=%v", svc, ok, err)
		}
	}
	start := time.Now()
	if err := st.BindEnforcedSpecs(specs); err != nil {
		t.Fatalf("BindEnforcedSpecs(1024): %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("V030-P2-10 REGRESSION: O(K) BindEnforcedSpecs(1024) took %v (expected < 200ms)", elapsed)
	}
}
