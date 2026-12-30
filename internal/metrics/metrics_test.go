package metrics

import (
	"bytes"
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
	for i := 0; i < maxCounterSeries+50; i++ {
		svc := "ephemeral-" + strings.Repeat("x", 4) + string(rune('a'+(i%26))) + "-" + time.Duration(i).String()
		reg.IncRequest(svc, "ALLOW", "POLICY_AUTO_ALLOW")
		reg.IncShadowWould(svc, "DENY", "PAYEE_DENIED")
		reg.IncSecretRedacted(svc)
	}
	reg.mu.Lock()
	reqLen := len(reg.requests)
	shLen := len(reg.shadowWould)
	redLen := len(reg.secretsRedacted)
	reg.mu.Unlock()

	if reqLen > maxCounterSeries+1 || shLen > maxCounterSeries+1 || redLen > maxCounterSeries+1 {
		t.Fatalf("cardinality overflow guard failed: req=%d sh=%d red=%d (cap=%d)", reqLen, shLen, redLen, maxCounterSeries)
	}
	var buf bytes.Buffer
	reg.WritePrometheus(&buf, RuntimeSnapshot{})
	if !strings.Contains(buf.String(), `service="_overflow"`) {
		t.Fatal("expected overflow series to aggregate under _overflow")
	}
}
