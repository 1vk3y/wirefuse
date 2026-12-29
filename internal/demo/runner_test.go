package demo

import (
	"bytes"
	"strings"
	"testing"
)

func TestDemoRunAllSevenBoundaries(t *testing.T) {
	var out bytes.Buffer
	if err := Run(&out); err != nil {
		t.Fatalf("demo.Run failed: %v\noutput:\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"[PASS] Case 1",
		"[REDACTED_BY_WIREFUSE]",
		"[PASS] Case 2",
		"PAYEE_DENIED",
		"HARD_AMOUNT_LIMIT_EXCEEDED",
		"[PASS] Case 3",
		"INTENT_MISMATCH",
		"GRANT_ALREADY_CONSUMED",
		"[PASS] Case 4",
		"DAILY_LIMIT_EXCEEDED",
		"[PASS] Case 5",
		"[PASS] Case 6",
		"EGRESS_DENIED",
		"[PASS] Case 7",
		"ALL 7 SECURITY BOUNDARIES HELD | Upstream settled: 6 legit calls only",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("demo output missing %q\nfull output:\n%s", want, got)
		}
	}
}
