package policy

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestExactDecimalParsing(t *testing.T) {
	// Classic float64 trap: 19.99 * 100 in IEEE754 can drift; integer arithmetic must be exact.
	minor, disp, err := parseDecimalToMinor("19.99", 100)
	if err != nil || minor != 1999 || disp != "19.99" {
		t.Fatalf("got minor=%d disp=%q err=%v", minor, disp, err)
	}

	minor2, _, err := parseDecimalToMinor("0.01", 100)
	if err != nil || minor2 != 1 {
		t.Fatalf("got minor=%d err=%v", minor2, err)
	}

	for _, bad := range []string{"-50", "+50", "1e6", "50.001", "NaN", ""} {
		if _, _, err := parseDecimalToMinor(bad, 100); err == nil {
			t.Fatalf("expected error for invalid amount %q", bad)
		}
	}
}

func TestCanonicalIntentHashDeterminismAndSensitivity(t *testing.T) {
	cfg := &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"}

	i1, err := ExtractAndHash("POST", "api.bank.test", "/v1/transfer", "b=2&a=1", []byte(`{"to": "vendor_ok", "amount": 50}`), cfg)
	if err != nil {
		t.Fatalf("i1 err: %v", err)
	}
	i2, err := ExtractAndHash("POST", "API.BANK.TEST", "/v1/transfer", "a=1&b=2", []byte(`{"amount":50,"to":"vendor_ok"}`), cfg)
	if err != nil {
		t.Fatalf("i2 err: %v", err)
	}
	if i1.IntentHash != i2.IntentHash {
		t.Fatalf("equivalent canonical requests produced different hashes: %s vs %s", i1.IntentHash, i2.IntentHash)
	}

	// 1-cent difference must change hash!
	i3, err := ExtractAndHash("POST", "api.bank.test", "/v1/transfer", "a=1&b=2", []byte(`{"amount":50.01,"to":"vendor_ok"}`), cfg)
	if err != nil {
		t.Fatalf("i3 err: %v", err)
	}
	if i1.IntentHash == i3.IntentHash {
		t.Fatal("1-cent change failed to alter intent hash")
	}
}

func TestFormParameterPollutionRejected(t *testing.T) {
	cfg := &ExtractConfig{Format: "form", Amount: "amount", AmountScale: 1, Payee: "charge"}
	if _, err := ExtractAndHash("POST", "api.stripe.com", "/v1/refunds", "", []byte("charge=ch_1&amount=100&amount=999999"), cfg); err == nil {
		t.Fatal("expected duplicate form amount parameter (HPP) to be rejected")
	}
}

func TestConcurrentDailyLimitAtomicity(t *testing.T) {
	i64 := func(v int64) *int64 { return &v }
	cfg := &Config{
		Version: 1,
		Services: []ServiceRule{
			{
				Name:       "bank",
				Host:       "bank.example.com",
				PathPrefix: "/v1/transfer",
				Methods:    []string{"POST"},
				Extract:    &ExtractConfig{Format: "json", Amount: "amount", AmountScale: 100, Payee: "to"},
				Rules: GuardrailRules{
					AutoAllowMax: i64(10000), // $100
					DailyLimit:   i64(50000), // $500 -> max 5 requests of $95 ($475 <= $500)
				},
			},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	st, _ := OpenState("")
	eng := NewEngine(cfg, st)

	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := eng.Evaluate("POST", "bank.example.com", 443, "/v1/transfer", "", []byte(`{"to":"vendor_ok","amount":95}`))
			if res.Decision == DecisionAllow {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Fatalf("daily limit race! expected exactly 5 allowed ($475/$500), got %d", got)
	}
}
