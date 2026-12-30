package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestAuditConcurrentCloseNoRaceAndRejectsPostCloseRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := l.Record(Event{EventType: "REQUEST_ALLOWED", Decision: "ALLOW"}); err != nil {
		t.Fatalf("first Record: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_ = l.Close()
			} else {
				_, _ = l.Record(Event{EventType: "REQUEST_ALLOWED", Decision: "ALLOW"})
			}
		}(i)
	}
	wg.Wait()

	// After Close, Record MUST fail with ErrClosed rather than degrading to memory mode.
	if _, err := l.Record(Event{EventType: "AFTER_CLOSE", Decision: "ALLOW"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}

	// Disk chain must remain intact and verifiable.
	if _, err := VerifyFile(path); err != nil {
		t.Fatalf("VerifyFile after concurrent close: %v", err)
	}
}

func TestAuditRejectsMissingTrailingNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := l.Record(Event{EventType: "REQUEST_ALLOWED", Decision: "ALLOW"}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	_ = l.Close()

	// Strip trailing newline -> Open must fail closed rather than concatenating lines.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	trimmed := strings.TrimRight(string(raw), "\n")
	if err := os.WriteFile(path, []byte(trimmed), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("expected Open to reject JSONL missing trailing newline")
	}
}

func TestAuditBrokenStateStaysFailClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Sabotage underlying fd to simulate write/sync failure without calling l.Close().
	_ = l.file.Close()

	if _, err := l.Record(Event{EventType: "FAIL_1", Decision: "ALLOW"}); err == nil {
		t.Fatal("expected first write failure on closed fd")
	}
	if _, err := l.Record(Event{EventType: "FAIL_2", Decision: "ALLOW"}); !errors.Is(err, ErrBroken) {
		t.Fatalf("expected ErrBroken on subsequent Record, got %v", err)
	}
}

func TestAuditHeadTracking(t *testing.T) {
	l, err := Open("")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = l.Close() }()

	seq, hash := l.Head()
	if seq != 0 || hash != GenesisHash {
		t.Fatalf("initial Head() = (%d, %q), want (0, %q)", seq, hash, GenesisHash)
	}
	rec, err := l.Record(Event{EventType: "POLICY_DECISION", Decision: "ALLOW"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	seq2, hash2 := l.Head()
	if seq2 != 1 || hash2 != rec.Hash {
		t.Fatalf("after 1 record Head() = (%d, %q), want (1, %q)", seq2, hash2, rec.Hash)
	}
}

func TestAuditHasMigrationAuditAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l1, err := Open(path)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	if l1.HasMigrationAudit("mig_abc123") || l1.HasMigrationAudit("") {
		t.Fatal("expected false before recording migration audit")
	}
	// Non-migration event with same RequestID must NOT satisfy HasMigrationAudit.
	if _, err := l1.Record(Event{RequestID: "mig_abc123", EventType: "REQUEST_ALLOWED", Decision: "ALLOW"}); err != nil {
		t.Fatalf("Record non-migration: %v", err)
	}
	if l1.HasMigrationAudit("mig_abc123") {
		t.Fatal("non-migration event must not match HasMigrationAudit")
	}
	if _, err := l1.Record(Event{
		RequestID: "mig_abc123",
		EventType: "STATE_LEGACY_UNITS_MIGRATED",
		Decision:  "ALLOW",
		Reason:    "EXPLICIT_UNIT_MIGRATION",
	}); err != nil {
		t.Fatalf("Record migration: %v", err)
	}
	if !l1.HasMigrationAudit("mig_abc123") {
		t.Fatal("expected HasMigrationAudit=true immediately after Record")
	}
	if err := l1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen from disk and confirm Open() indexes historical migration IDs.
	l2, err := Open(path)
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer func() { _ = l2.Close() }()
	if !l2.HasMigrationAudit("mig_abc123") {
		t.Fatal("expected HasMigrationAudit=true after reopening from disk")
	}
	if l2.HasMigrationAudit("mig_other") {
		t.Fatal("expected HasMigrationAudit=false for unknown migration ID")
	}
}
