package metrics

import (
	"bytes"
	"fmt"
	"math"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRegistryWritePrometheusAndConcurrency(t *testing.T) {
	reg := NewRegistry("v0.2.0-test")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				reg.IncRequest("stripe-refunds", "ALLOW", "POLICY_AUTO_ALLOW")
				reg.IncRequest("stripe-refunds", "SHADOW_ALLOW", "POLICY_SHADOW_ALLOW")
				reg.IncShadowWould("stripe-refunds", "DENY", "HARD_AMOUNT_LIMIT_EXCEEDED")
				reg.IncSecretRedacted("stripe-refunds")
				reg.IncApprovalDecision("approved")
				reg.ObserveApprovalWait(250 * time.Millisecond)
			}
		}()
	}
	wg.Wait()

	reg.IncPolicyReload(true)
	reg.IncPolicyReload(false)
	reg.ObserveApprovalWait(12 * time.Second)

	lim := int64(50000)
	var buf bytes.Buffer
	reg.WritePrometheus(&buf, RuntimeSnapshot{
		ActiveTunnels:     3,
		ApprovalsPending:  2,
		ApprovalsActive:   4,
		NotificationsDrop: 1,
		LedgerBroken:      true,
		AuditBroken:       false,
		AuditRecordsTotal: 42,
		ServiceSpends: []ServiceSpendSnapshot{
			{Service: "stripe-refunds", SpendMinor: 12500, LimitMinor: &lim},
		},
	})

	out := buf.String()
	for _, want := range []string{
		`wirefuse_info{version="v0.2.0-test"} 1`,
		`wirefuse_ledger_broken 1`,
		`wirefuse_audit_broken 0`,
		`wirefuse_audit_records_total 42`,
		`wirefuse_active_tunnels 3`,
		`wirefuse_approvals_pending 2`,
		`wirefuse_approvals_active 4`,
		`wirefuse_approval_notifications_dropped_total 1`,
		`wirefuse_requests_total{service="stripe-refunds",decision="allow",reason="POLICY_AUTO_ALLOW"} 200`,
		`wirefuse_requests_total{service="stripe-refunds",decision="shadow_allow",reason="POLICY_SHADOW_ALLOW"} 200`,
		`wirefuse_shadow_would_total{service="stripe-refunds",would_decision="deny",would_reason="HARD_AMOUNT_LIMIT_EXCEEDED"} 200`,
		`wirefuse_secrets_redacted_total{service="stripe-refunds"} 200`,
		`wirefuse_approvals_decisions_total{status="approved"} 200`,
		`wirefuse_approval_wait_seconds_bucket{le="0.5"} 200`,
		`wirefuse_approval_wait_seconds_bucket{le="15"} 201`,
		`wirefuse_approval_wait_seconds_bucket{le="+Inf"} 201`,
		`wirefuse_approval_wait_seconds_count 201`,
		`wirefuse_daily_spend_minor{service="stripe-refunds"} 12500`,
		`wirefuse_daily_limit_minor{service="stripe-refunds"} 50000`,
		`wirefuse_policy_reloads_total{result="success"} 1`,
		`wirefuse_policy_reloads_total{result="error"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("prometheus output missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestRegistryCardinalityOverflowGuard(t *testing.T) {
	reg := NewRegistry("v0.2.0-test")
	decisions := []struct{ dec, reason string }{
		{"ALLOW", "POLICY_AUTO_ALLOW"},
		{"DENY", "PAYEE_DENIED"},
		{"DENY", "DAILY_LIMIT_EXCEEDED"},
		{"ESCALATE", "AMOUNT_REQUIRES_APPROVAL"},
		{"UNKNOWN", "UPSTREAM_OUTCOME_UNKNOWN"},
	}
	for i := 0; i < maxCounterSeries+1000; i++ {
		svc := "ephemeral-" + time.Duration(i).String()
		d := decisions[i%len(decisions)]
		reg.IncRequest(svc, d.dec, d.reason)
		reg.IncShadowWould(svc, d.dec, d.reason)
		reg.IncSecretRedacted(svc)
	}
	reg.mu.Lock()
	reqLen := len(reg.requests)
	shLen := len(reg.shadowWould)
	redLen := len(reg.secretsRedacted)
	var reqSum, shSum, redSum uint64
	for _, v := range reg.requests {
		reqSum += v
	}
	for _, v := range reg.shadowWould {
		shSum += v
	}
	for _, v := range reg.secretsRedacted {
		redSum += v
	}
	reg.mu.Unlock()

	if reqLen > maxCounterSeries || shLen > maxCounterSeries || redLen > maxCounterSeries {
		t.Fatalf("V020-P3-03-R REGRESSION: exceeded strict maxCounterSeries=%d: req=%d sh=%d red=%d", maxCounterSeries, reqLen, shLen, redLen)
	}
	wantTotal := uint64(maxCounterSeries + 1000)
	if reqSum != wantTotal || shSum != wantTotal || redSum != wantTotal {
		t.Fatalf("lost counts under cardinality cap: req=%d sh=%d red=%d want=%d", reqSum, shSum, redSum, wantTotal)
	}
	var buf bytes.Buffer
	reg.WritePrometheus(&buf, RuntimeSnapshot{})
	if !strings.Contains(buf.String(), `service="_overflow"`) {
		t.Fatal("expected overflow series to aggregate under _overflow")
	}
}

func TestV030P207AndP208AgentSpendGaugeCapAndNoDefaultCollision(t *testing.T) {
	reg := NewRegistry("v0.3.0-test")

	// 1. 5,000 composite spend buckets MUST cap strictly at 4,096 exported series
	// and report 904 omitted buckets without summing incompatible currencies (V030-P2-07).
	spends := make([]AgentSpendSnapshot, 0, 5000)
	for i := 0; i < 5000; i++ {
		spends = append(spends, AgentSpendSnapshot{
			Agent:      fmt.Sprintf("bot-%04d", i),
			Service:    "bank",
			Currency:   "USD",
			SpendMinor: int64(i + 1),
		})
	}
	var buf bytes.Buffer
	reg.WritePrometheus(&buf, RuntimeSnapshot{AgentSpends: spends})
	out := buf.String()
	exported := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "wirefuse_agent_daily_spend_minor{") {
			exported++
		}
	}
	if exported != maxCounterSeries {
		t.Fatalf("V030-P2-07 REGRESSION: expected strictly %d agent spend gauge series, got %d", maxCounterSeries, exported)
	}
	if !strings.Contains(out, "wirefuse_agent_daily_spend_omitted_buckets 904") {
		t.Fatalf("missing omitted bucket gauge in output")
	}

	// 2. Agent literally named "_default" MUST NOT collide with anonymous agent="" (V030-P2-08).
	var buf2 bytes.Buffer
	reg.WritePrometheus(&buf2, RuntimeSnapshot{
		AgentSpends: []AgentSpendSnapshot{
			{Agent: "", Service: "fx", Currency: "USD", SpendMinor: 100},
			{Agent: "_default", Service: "fx", Currency: "USD", SpendMinor: 200},
		},
		CurrencyLimits: []CurrencyLimitSnapshot{
			{Service: "fx", Currency: "USD", LimitMinor: 500},
		},
	})
	out2 := buf2.String()
	for _, want := range []string{
		`wirefuse_agent_daily_spend_minor{agent="",service="fx",currency="USD"} 100`,
		`wirefuse_agent_daily_spend_minor{agent="_default",service="fx",currency="USD"} 200`,
		`wirefuse_currency_daily_limit_minor{service="fx",currency="USD"} 500`,
	} {
		if !strings.Contains(out2, want) {
			t.Fatalf("V030-P2-08 REGRESSION: missing %q in:\n%s", want, out2)
		}
	}

	// Duplicate/whitespace-padded entries with the same normalized label tuple
	// MUST be deduplicated so Prometheus never sees duplicate samples.
	var buf3 bytes.Buffer
	reg.WritePrometheus(&buf3, RuntimeSnapshot{
		AgentSpends: []AgentSpendSnapshot{
			{Agent: "", Service: "fx", Currency: "USD", SpendMinor: 100},
			{Agent: "  ", Service: "fx", Currency: "USD ", SpendMinor: 150},
		},
	})
	if got := strings.Count(buf3.String(), `wirefuse_agent_daily_spend_minor{agent="",service="fx",currency="USD"}`); got != 1 {
		t.Fatalf("V030-P2-08 REGRESSION: expected 1 deduplicated sample, got %d:\n%s", got, buf3.String())
	}

	// 3. Cross-agent service spend totals at MaxInt64-1, MaxInt64, MaxInt64+1,
	// and 3 * 2^62 MUST emit exact non-negative decimals without int64 wraparound!
	maxMinus1 := big.NewInt(math.MaxInt64 - 1)
	maxExact := big.NewInt(math.MaxInt64)
	maxPlus1 := new(big.Int).Add(big.NewInt(math.MaxInt64), big.NewInt(1))
	threeAgents := new(big.Int).Mul(big.NewInt(3), big.NewInt(1<<62))
	var buf4 bytes.Buffer
	reg.WritePrometheus(&buf4, RuntimeSnapshot{
		ServiceSpends: []ServiceSpendSnapshot{
			{Service: "s1-max-minus-1", SpendMinorBig: maxMinus1},
			{Service: "s2-max-exact", SpendMinorBig: maxExact},
			{Service: "s3-max-plus-1", SpendMinorBig: maxPlus1},
			{Service: "s4-three-agents", SpendMinorBig: threeAgents},
		},
	})
	out4 := buf4.String()
	for _, want := range []string{
		`wirefuse_daily_spend_minor{service="s1-max-minus-1"} 9223372036854775806`,
		`wirefuse_daily_spend_minor{service="s2-max-exact"} 9223372036854775807`,
		`wirefuse_daily_spend_minor{service="s3-max-plus-1"} 9223372036854775808`,
		`wirefuse_daily_spend_minor{service="s4-three-agents"} 13835058055282163712`,
	} {
		if !strings.Contains(out4, want) {
			t.Fatalf("V030-P2-08 REGRESSION: missing %q in:\n%s", want, out4)
		}
	}
	if strings.Contains(out4, "wirefuse_daily_spend_minor{service=\"s") && strings.Contains(out4, "} -") {
		t.Fatalf("V030-P2-08 REGRESSION: negative service spend total emitted:\n%s", out4)
	}
}
