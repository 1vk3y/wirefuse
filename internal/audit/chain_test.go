package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditChainResumeAndTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	l1, err := Open(path)
	if err != nil {
		t.Fatalf("open1: %v", err)
	}
	amt := int64(5000)
	if _, err := l1.Record(Event{EventType: "REQUEST_ALLOWED", Service: "bank", Decision: "ALLOW", AmountMinor: &amt, Payee: "vendor_ok"}); err != nil {
		t.Fatalf("rec1: %v", err)
	}
	if _, err := l1.Record(Event{EventType: "REQUEST_DENIED", Service: "bank", Decision: "DENY", Reason: "PAYEE_DENIED"}); err != nil {
		t.Fatalf("rec2: %v", err)
	}
	if err := l1.Close(); err != nil {
		t.Fatalf("close1: %v", err)
	}

	// Reopen and append a third event; chain must continue seamlessly from seq=2.
	l2, err := Open(path)
	if err != nil {
		t.Fatalf("open2: %v", err)
	}
	if _, err := l2.Record(Event{EventType: "GRANT_CONSUMED", Service: "bank", Decision: "ALLOW"}); err != nil {
		t.Fatalf("rec3: %v", err)
	}
	_ = l2.Close()

	rep, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify intact: %v", err)
	}
	if rep.Count != 3 {
		t.Fatalf("expected 3 records, got %d", rep.Count)
	}

	// Flip 1 byte in record 1 -> VerifyFile AND Open must both fail closed!
	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), "vendor_ok", "vendor_zz", 1)
	_ = os.WriteFile(path, []byte(tampered), 0o600)

	if _, err := VerifyFile(path); err == nil {
		t.Fatal("expected VerifyFile to reject tampered audit log")
	}
	if _, err := Open(path); err == nil {
		t.Fatal("expected Open to fail closed on tampered audit log")
	}
}
