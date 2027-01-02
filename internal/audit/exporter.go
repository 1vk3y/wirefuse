package audit

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
)

// ErrAuditMisconfigured is returned when a required AuditExporter (such as a
// MultiExporter's Primary, a strict Secondary, or a typed-nil exporter wired
// into the proxy) is missing or nil.
var ErrAuditMisconfigured = errors.New("audit: exporter misconfigured")

// AuditExporter is the fail-closed audit sink interface used by the proxy
// pipeline, HITL gate, and CLI lifecycle. The default Apache-2.0
// implementation is the tamper-evident local SHA-256 JSONL *ChainLogger;
// enterprise SIEM or WORM compliance exporters implement or wrap this
// interface (for example, via MultiExporter).
type AuditExporter interface {
	Record(ev Event) (Event, error)
	HasMigrationAudit(migrationID string) bool
	Head() (seq uint64, hash string)
	BrokenErr() error
	Close() error
}

var _ AuditExporter = (*ChainLogger)(nil)

// IsNilExporter reports whether e is either an untyped nil interface or a
// typed-nil concrete value (e.g. (*ChainLogger)(nil) or a nil custom wrapper).
func IsNilExporter(e AuditExporter) bool {
	if e == nil {
		return true
	}
	v := reflect.ValueOf(e)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Slice, reflect.Map, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

type misconfiguredExporter struct {
	err error
}

// NewMisconfiguredExporter returns an AuditExporter that fails closed on every
// Record and reports err from BrokenErr(). Used when a caller explicitly wires
// a typed-nil concrete exporter into an interface slot.
func NewMisconfiguredExporter(err error) AuditExporter {
	if err == nil {
		err = ErrAuditMisconfigured
	}
	return &misconfiguredExporter{err: err}
}

func (m *misconfiguredExporter) Record(_ Event) (Event, error) { return Event{}, m.err }
func (m *misconfiguredExporter) HasMigrationAudit(_ string) bool {
	return false
}
func (m *misconfiguredExporter) Head() (uint64, string) { return 0, GenesisHash }
func (m *misconfiguredExporter) BrokenErr() error       { return m.err }
func (m *misconfiguredExporter) Close() error           { return nil }

// MultiExporter fans out audit events from an authoritative Primary exporter
// (typically the local SHA-256 *ChainLogger) to one or more Secondary
// exporters (such as an enterprise SIEM or WORM sink).
//
// Invariants:
//   - Primary is always recorded first in strict causal order; each secondary
//     and OnSecondaryError callback receives an independent deep-copied Event
//     (CloneEvent) in primary sequence order.
//   - Primary and (when FailClosedSecondary is true) all declared Secondaries
//     must be non-nil (including typed-nil rejection); misconfiguration fails
//     both Record() and BrokenErr() consistently with ErrAuditMisconfigured.
//   - Close() rejects new Record() calls immediately, waits for all in-flight
//     Record() calls to finish draining, and closes Primary and all non-nil
//     Secondaries exactly once while aggregating errors. Concurrent Close()
//     callers block until the drain and underlying closes complete and receive
//     the same final aggregated close error (fixes V040-P2-03).
//   - BrokenErr() remains non-blocking during drain and reflects configuration
//     and underlying exporter health.
type MultiExporter struct {
	Primary             AuditExporter
	Secondaries         []AuditExporter
	FailClosedSecondary bool
	OnSecondaryError    func(idx int, ev Event, err error)

	mu        sync.Mutex
	cond      *sync.Cond
	closing   bool
	closeDone chan struct{}
	closeErr  error
	inFlight  int
	recordMu  sync.Mutex
}

var _ AuditExporter = (*MultiExporter)(nil)

// NewMultiExporter validates and constructs a MultiExporter upfront, rejecting
// missing/typed-nil Primary and (when failClosedSecondary is true) missing or
// typed-nil Secondaries immediately.
func NewMultiExporter(primary AuditExporter, secondaries []AuditExporter, failClosedSecondary bool, onSecondaryError func(idx int, ev Event, err error)) (*MultiExporter, error) {
	m := &MultiExporter{
		Primary:             primary,
		Secondaries:         append([]AuditExporter(nil), secondaries...),
		FailClosedSecondary: failClosedSecondary,
		OnSecondaryError:    onSecondaryError,
	}
	if err := m.configErr(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *MultiExporter) configErr() error {
	if m == nil || IsNilExporter(m.Primary) {
		return fmt.Errorf("%w: MultiExporter missing primary exporter", ErrAuditMisconfigured)
	}
	if m.FailClosedSecondary {
		for i, sec := range m.Secondaries {
			if IsNilExporter(sec) {
				return fmt.Errorf("%w: MultiExporter strict secondary exporter at index %d is nil", ErrAuditMisconfigured, i)
			}
		}
	}
	return nil
}

func (m *MultiExporter) Record(ev Event) (Event, error) {
	if m == nil {
		return Event{}, fmt.Errorf("%w: MultiExporter is nil", ErrAuditMisconfigured)
	}
	m.mu.Lock()
	if m.closing {
		m.mu.Unlock()
		return Event{}, ErrClosed
	}
	if err := m.configErr(); err != nil {
		m.mu.Unlock()
		return Event{}, err
	}
	m.inFlight++
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.inFlight--
		if m.inFlight == 0 && m.cond != nil {
			m.cond.Broadcast()
		}
		m.mu.Unlock()
	}()

	// Serialize primary write + secondary fan-out so secondaries observe events
	// in strict primary sequence order without holding m.mu across callbacks
	// (fixes V040-P2-03).
	m.recordMu.Lock()
	defer m.recordMu.Unlock()

	recorded, err := m.Primary.Record(CloneEvent(ev))
	if err != nil {
		return Event{}, err
	}
	var secErrs []error
	for i, sec := range m.Secondaries {
		if sec == nil {
			continue
		}
		if IsNilExporter(sec) {
			serr := fmt.Errorf("%w: secondary audit exporter at index %d is typed nil", ErrAuditMisconfigured, i)
			if m.OnSecondaryError != nil {
				m.OnSecondaryError(i, CloneEvent(recorded), serr)
			}
			if m.FailClosedSecondary {
				secErrs = append(secErrs, serr)
			}
			continue
		}
		if _, serr := sec.Record(CloneEvent(recorded)); serr != nil {
			if m.OnSecondaryError != nil {
				m.OnSecondaryError(i, CloneEvent(recorded), serr)
			}
			if m.FailClosedSecondary {
				secErrs = append(secErrs, serr)
			}
		}
	}
	if len(secErrs) > 0 {
		return CloneEvent(recorded), errors.Join(secErrs...)
	}
	return CloneEvent(recorded), nil
}

func (m *MultiExporter) HasMigrationAudit(migrationID string) bool {
	if m == nil || IsNilExporter(m.Primary) {
		return false
	}
	return m.Primary.HasMigrationAudit(migrationID)
}

func (m *MultiExporter) Head() (uint64, string) {
	if m == nil || IsNilExporter(m.Primary) {
		return 0, GenesisHash
	}
	return m.Primary.Head()
}

func (m *MultiExporter) BrokenErr() error {
	if err := m.configErr(); err != nil {
		return err
	}
	if err := m.Primary.BrokenErr(); err != nil {
		return err
	}
	if m.FailClosedSecondary {
		for _, sec := range m.Secondaries {
			if err := sec.BrokenErr(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *MultiExporter) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.closing {
		done := m.closeDone
		m.mu.Unlock()
		<-done
		return m.closeErr
	}
	m.closing = true
	done := make(chan struct{})
	m.closeDone = done
	if m.inFlight > 0 {
		if m.cond == nil {
			m.cond = sync.NewCond(&m.mu)
		}
		for m.inFlight > 0 {
			m.cond.Wait()
		}
	}
	m.mu.Unlock()

	var errs []error
	if !IsNilExporter(m.Primary) {
		if err := m.Primary.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, sec := range m.Secondaries {
		if !IsNilExporter(sec) {
			if err := sec.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	m.closeErr = errors.Join(errs...)
	close(done)
	return m.closeErr
}
