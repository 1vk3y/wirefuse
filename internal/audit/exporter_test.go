package audit

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
)

type memSecondaryExporter struct {
	mu      sync.Mutex
	events  []Event
	failErr error
	closed  bool
	broken  error
}

func (m *memSecondaryExporter) Record(ev Event) (Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		m.broken = m.failErr
		return Event{}, m.failErr
	}
	m.events = append(m.events, ev)
	return ev, nil
}
func (m *memSecondaryExporter) HasMigrationAudit(_ string) bool { return false }
func (m *memSecondaryExporter) Head() (uint64, string)          { return uint64(len(m.events)), GenesisHash }
func (m *memSecondaryExporter) BrokenErr() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.broken
}
func (m *memSecondaryExporter) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

func TestV040MultiExporterPrimaryAndSecondaryModes(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	primary, err := Open(auditPath)
	if err != nil {
		t.Fatalf("Open primary: %v", err)
	}
	sec := &memSecondaryExporter{}
	var callbackErrs int
	multi := &MultiExporter{
		Primary:             primary,
		Secondaries:         []AuditExporter{sec},
		FailClosedSecondary: false,
		OnSecondaryError: func(_ int, _ Event, _ error) {
			callbackErrs++
		},
	}

	ev1, err := multi.Record(Event{EventType: "REQUEST_ALLOWED", Service: "bank", Decision: "ALLOW", Reason: "OK"})
	if err != nil || ev1.Seq != 1 || ev1.Hash == "" {
		t.Fatalf("Record 1 failed: ev=%+v err=%v", ev1, err)
	}
	if len(sec.events) != 1 || sec.events[0].Hash != ev1.Hash || sec.events[0].Seq != 1 {
		t.Fatalf("secondary did not receive chained primary event: %+v", sec.events)
	}

	// Best-effort secondary error does NOT fail primary record when FailClosedSecondary=false.
	sec.failErr = errors.New("siem offline")
	ev2, err := multi.Record(Event{EventType: "REQUEST_DENIED", Service: "bank", Decision: "DENY", Reason: "TEST"})
	if err != nil || ev2.Seq != 2 {
		t.Fatalf("best-effort secondary should not fail primary: ev=%+v err=%v", ev2, err)
	}
	if callbackErrs != 1 {
		t.Fatalf("expected 1 OnSecondaryError callback, got %d", callbackErrs)
	}
	if multi.BrokenErr() != nil {
		t.Fatalf("best-effort secondary should not trip BrokenErr: %v", multi.BrokenErr())
	}

	// Fail-closed secondary mode MUST return secondary error and report BrokenErr.
	multi.FailClosedSecondary = true
	if _, err := multi.Record(Event{EventType: "REQUEST_ALLOWED", Service: "bank", Decision: "ALLOW"}); err == nil {
		t.Fatal("expected error in FailClosedSecondary mode")
	}
	if multi.BrokenErr() == nil {
		t.Fatal("expected BrokenErr in FailClosedSecondary mode")
	}

	if err := multi.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !sec.closed {
		t.Fatal("secondary exporter was not closed")
	}
	if _, err := VerifyFile(auditPath); err != nil {
		t.Fatalf("primary audit chain verification failed: %v", err)
	}
}
