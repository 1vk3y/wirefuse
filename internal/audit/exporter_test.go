package audit

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

type customNilAuditWrapper struct{}

func (c *customNilAuditWrapper) Record(ev Event) (Event, error) {
	if c == nil {
		panic("nil customNilAuditWrapper")
	}
	return ev, nil
}
func (c *customNilAuditWrapper) HasMigrationAudit(_ string) bool { return false }
func (c *customNilAuditWrapper) Head() (uint64, string)          { return 0, GenesisHash }
func (c *customNilAuditWrapper) BrokenErr() error                { return nil }
func (c *customNilAuditWrapper) Close() error                    { return nil }

type hookSecondaryExporter struct {
	mu      sync.Mutex
	onRec   func(ev Event) error
	events  []Event
	closed  bool
	closeFn func() error
}

func (h *hookSecondaryExporter) Record(ev Event) (Event, error) {
	if h.onRec != nil {
		if err := h.onRec(ev); err != nil {
			return Event{}, err
		}
	}
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
	return ev, nil
}
func (h *hookSecondaryExporter) HasMigrationAudit(_ string) bool { return false }
func (h *hookSecondaryExporter) Head() (uint64, string)          { return 0, GenesisHash }
func (h *hookSecondaryExporter) BrokenErr() error                { return nil }
func (h *hookSecondaryExporter) Close() error {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	if h.closeFn != nil {
		return h.closeFn()
	}
	return nil
}

// TestV040R2P102P103P203MultiExporterHardening verifies typed-nil rejection
// (V040-P1-02), Event pointer deep-copy isolation across primary/secondaries/
// callbacks (V040-P1-03), and strict sequence ordering + Close draining (V040-P2-03).
func TestV040R2P102P103P203MultiExporterHardening(t *testing.T) {
	// 1. P1-02: untyped nil & typed-nil Primary or strict Secondary fail consistently on NewMultiExporter, Record, and BrokenErr!
	var nilChain *ChainLogger
	var nilCustom *customNilAuditWrapper
	validPrimary, err := Open("")
	if err != nil {
		t.Fatalf("Open memory primary: %v", err)
	}
	defer func() { _ = validPrimary.Close() }()

	badConfigs := []struct {
		name string
		m    *MultiExporter
	}{
		{"untyped_nil_primary", &MultiExporter{Primary: nil}},
		{"typed_nil_chain_primary", &MultiExporter{Primary: nilChain}},
		{"typed_nil_custom_primary", &MultiExporter{Primary: nilCustom}},
		{"strict_typed_nil_chain_secondary", &MultiExporter{Primary: validPrimary, Secondaries: []AuditExporter{nilChain}, FailClosedSecondary: true}},
		{"strict_typed_nil_custom_secondary", &MultiExporter{Primary: validPrimary, Secondaries: []AuditExporter{nilCustom}, FailClosedSecondary: true}},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewMultiExporter(tc.m.Primary, tc.m.Secondaries, tc.m.FailClosedSecondary, nil); !errors.Is(err, ErrAuditMisconfigured) {
				t.Fatalf("NewMultiExporter(%s) expected ErrAuditMisconfigured, got %v", tc.name, err)
			}
			if err := tc.m.BrokenErr(); !errors.Is(err, ErrAuditMisconfigured) {
				t.Fatalf("BrokenErr(%s) expected ErrAuditMisconfigured, got %v", tc.name, err)
			}
			if _, err := tc.m.Record(Event{EventType: "TEST"}); !errors.Is(err, ErrAuditMisconfigured) {
				t.Fatalf("Record(%s) expected ErrAuditMisconfigured, got %v", tc.name, err)
			}
			if err := tc.m.Close(); err != nil {
				t.Fatalf("Close(%s) unexpected error: %v", tc.name, err)
			}
		})
	}

	// Best-effort mode with typed-nil custom secondary MUST NOT panic and reports error to OnSecondaryError.
	bePrimary, err := Open("")
	if err != nil {
		t.Fatalf("Open best-effort primary: %v", err)
	}
	defer func() { _ = bePrimary.Close() }()
	var reportedErr error
	beMulti := &MultiExporter{
		Primary:             bePrimary,
		Secondaries:         []AuditExporter{nilCustom},
		FailClosedSecondary: false,
		OnSecondaryError: func(_ int, _ Event, err error) {
			reportedErr = err
		},
	}
	if _, err := beMulti.Record(Event{EventType: "BEST_EFFORT"}); err != nil {
		t.Fatalf("best-effort Record failed: %v", err)
	}
	if !errors.Is(reportedErr, ErrAuditMisconfigured) {
		t.Fatalf("expected ErrAuditMisconfigured reported to OnSecondaryError, got %v", reportedErr)
	}

	// 2. P1-03: Event pointer fields (AmountMinor, LedgerAmountMinor) are deep-copied across primary, secondaries, callback, and return value!
	p2, _ := Open("")
	defer func() { _ = p2.Close() }()
	var sec2Amt, sec2Ledger int64
	mutSec1 := &hookSecondaryExporter{
		onRec: func(ev Event) error {
			*ev.AmountMinor = 0
			*ev.LedgerAmountMinor = 1
			return errors.New("boom")
		},
	}
	obsSec2 := &hookSecondaryExporter{
		onRec: func(ev Event) error {
			sec2Amt = *ev.AmountMinor
			sec2Ledger = *ev.LedgerAmountMinor
			return nil
		},
	}
	snapMulti := &MultiExporter{
		Primary:             p2,
		Secondaries:         []AuditExporter{mutSec1, obsSec2},
		FailClosedSecondary: false,
		OnSecondaryError: func(_ int, ev Event, _ error) {
			*ev.AmountMinor = 999
			*ev.LedgerAmountMinor = 888
		},
	}
	origAmt, origLedger := int64(55), int64(66)
	retEv, err := snapMulti.Record(Event{
		EventType:         "TEST_COPY",
		AmountMinor:       &origAmt,
		LedgerAmountMinor: &origLedger,
	})
	if err != nil {
		t.Fatalf("snapMulti.Record: %v", err)
	}
	if origAmt != 55 || origLedger != 66 {
		t.Fatalf("caller pointers mutated: (%d, %d)", origAmt, origLedger)
	}
	if *retEv.AmountMinor != 55 || *retEv.LedgerAmountMinor != 66 {
		t.Fatalf("returned Event pointers mutated: (%d, %d)", *retEv.AmountMinor, *retEv.LedgerAmountMinor)
	}
	if sec2Amt != 55 || sec2Ledger != 66 {
		t.Fatalf("secondary #2 saw mutated pointers from secondary #1 / callback: (%d, %d)", sec2Amt, sec2Ledger)
	}
	*retEv.AmountMinor = 777
	if *p2.mem[0].AmountMinor != 55 || *p2.mem[0].LedgerAmountMinor != 66 {
		t.Fatalf("primary mem Event mutated: (%d, %d)", *p2.mem[0].AmountMinor, *p2.mem[0].LedgerAmountMinor)
	}

	// 3. P2-03: Strict sequence ordering AND Close() drains in-flight Record() calls!
	p3, _ := Open("")
	inSec1 := make(chan struct{})
	releaseSec1 := make(chan struct{})
	var firstOnce sync.Once
	orderSec := &hookSecondaryExporter{
		onRec: func(ev Event) error {
			if ev.Seq == 1 {
				firstOnce.Do(func() { close(inSec1) })
				<-releaseSec1
			}
			return nil
		},
	}
	drainMulti := &MultiExporter{
		Primary:     p3,
		Secondaries: []AuditExporter{orderSec},
	}

	rec1Done := make(chan error, 1)
	go func() {
		_, err := drainMulti.Record(Event{EventType: "EV1"})
		rec1Done <- err
	}()
	<-inSec1

	// Launch concurrent Record #2 (will queue behind #1 in strict order) and then Close()!
	rec2Done := make(chan error, 1)
	go func() {
		_, err := drainMulti.Record(Event{EventType: "EV2"})
		rec2Done <- err
	}()

	// Wait briefly so rec2 can either enter in-flight or race with Close; then release rec1!
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- drainMulti.Close()
	}()
	select {
	case err := <-closeDone:
		t.Fatalf("V040-P2-03 REGRESSION: Close() returned early while Record #1 was still in-flight: err=%v", err)
	default:
	}

	close(releaseSec1)
	if err := <-rec1Done; err != nil {
		t.Fatalf("Record #1 failed while draining: %v", err)
	}
	err2 := <-rec2Done
	if err2 != nil && !errors.Is(err2, ErrClosed) {
		t.Fatalf("Record #2 returned unexpected error (want nil or ErrClosed): %v", err2)
	}
	if err := <-closeDone; err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	if _, err := drainMulti.Record(Event{EventType: "AFTER_CLOSE"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Record after Close expected ErrClosed, got %v", err)
	}
	// Verify every delivered event in orderSec is strictly increasing [1] or [1, 2].
	orderSec.mu.Lock()
	for i, ev := range orderSec.events {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("V040-P2-03 REGRESSION: secondary received out-of-order seq %d at index %d", ev.Seq, i)
		}
	}
	orderSec.mu.Unlock()
}

// TestV040R3P203ConcurrentDualCloseWaitsAndPropagatesError reproduces Codex's
// Round 2 Section 3.3 finding: a second concurrent Close() MUST block until
// the in-flight drain and single underlying close finish, and MUST receive the
// exact same aggregated close error as the first caller (closing V040-P2-03).
func TestV040R3P203ConcurrentDualCloseWaitsAndPropagatesError(t *testing.T) {
	errCloseBoom := errors.New("simulated secondary close failure")
	p, err := Open("")
	if err != nil {
		t.Fatalf("Open primary: %v", err)
	}

	inSecondary := make(chan struct{})
	releaseSecondary := make(chan struct{})
	var closeCalls atomic.Int32
	sec := &hookSecondaryExporter{
		onRec: func(_ Event) error {
			close(inSecondary)
			<-releaseSecondary
			return nil
		},
		closeFn: func() error {
			closeCalls.Add(1)
			return errCloseBoom
		},
	}

	multi := &MultiExporter{
		Primary:     p,
		Secondaries: []AuditExporter{sec},
	}

	recDone := make(chan error, 1)
	go func() {
		_, rerr := multi.Record(Event{EventType: "IN_FLIGHT"})
		recDone <- rerr
	}()
	<-inSecondary

	close1Done := make(chan error, 1)
	go func() {
		close1Done <- multi.Close()
	}()

	// Wait until first Close() has entered closing/drain state under multi.mu.
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		multi.mu.Lock()
		isClosing := multi.closing
		multi.mu.Unlock()
		if isClosing {
			break
		}
		time.Sleep(time.Millisecond)
	}

	// Start second concurrent Close() while first Close() is still draining!
	close2Done := make(chan error, 1)
	go func() {
		close2Done <- multi.Close()
	}()

	// Verify NEITHER Close() returns before the in-flight Record finishes!
	select {
	case err := <-close2Done:
		t.Fatalf("V040-P2-03 REGRESSION: second concurrent Close() returned early before drain finished: err=%v", err)
	case err := <-close1Done:
		t.Fatalf("V040-P2-03 REGRESSION: first Close() returned early before drain finished: err=%v", err)
	case <-time.After(60 * time.Millisecond):
	}

	// BrokenErr remains non-blocking during drain!
	if berr := multi.BrokenErr(); berr != nil {
		t.Fatalf("unexpected BrokenErr during healthy drain: %v", berr)
	}

	close(releaseSecondary)
	if err := <-recDone; err != nil {
		t.Fatalf("in-flight Record failed during drain: %v", err)
	}
	err1 := <-close1Done
	err2 := <-close2Done
	if !errors.Is(err1, errCloseBoom) || !errors.Is(err2, errCloseBoom) {
		t.Fatalf("V040-P2-03 REGRESSION: expected both concurrent Close() callers to receive errCloseBoom, got err1=%v err2=%v", err1, err2)
	}
	if got := closeCalls.Load(); got != 1 {
		t.Fatalf("expected underlying secondary Close() called exactly once, got %d", got)
	}
	// A subsequent third Close() returns the same aggregated error immediately without re-closing.
	if err3 := multi.Close(); !errors.Is(err3, errCloseBoom) || closeCalls.Load() != 1 {
		t.Fatalf("third Close() mismatch: err=%v closeCalls=%d", err3, closeCalls.Load())
	}
}
