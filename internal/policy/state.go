package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SpendStatus tracks the lifecycle of a daily-spend ledger entry so uncertain
// upstream dispatches are never mistakenly refunded.
type SpendStatus string

const (
	SpendReserved    SpendStatus = "reserved"    // Pre-dispatch capacity lock; may transition to DISPATCHING or RELEASED
	SpendDispatching SpendStatus = "dispatching" // Upstream send initiated; may transition to COMMITTED or UNKNOWN
	SpendCommitted   SpendStatus = "committed"   // Terminal: upstream response received
	SpendUnknown     SpendStatus = "unknown"     // Terminal (until reconciled): post-send ambiguity retained in 24h cap
)

var (
	// ErrSpendCannotRelease is returned when attempting to refund a ledger entry
	// that has already entered dispatching/committed/unknown state.
	ErrSpendCannotRelease = errors.New("policy: spend entry can no longer be released after dispatch")
	// ErrSpendNotFound is returned when transitioning a non-existent reservation ID.
	ErrSpendNotFound = errors.New("policy: spend reservation not found")
	// ErrInvalidSpendTransition is returned on illegal ledger state transitions.
	ErrInvalidSpendTransition = errors.New("policy: invalid spend state transition")
	// ErrAmountOverflow is returned when cumulative spend arithmetic overflows int64.
	ErrAmountOverflow = errors.New("policy: cumulative spend arithmetic overflow")
	// ErrStateLocked is returned when another process holds the exclusive writer lock.
	ErrStateLocked = errors.New("policy: state file is locked by another WireFuse writer")
	// ErrStateBroken is returned once a disk persistence error leaves durable state uncertain.
	ErrStateBroken = errors.New("policy: state store entered fail-closed mode after persistence failure")
	// ErrStateClosed is returned when mutating a closed StateStore.
	ErrStateClosed = errors.New("policy: state store is closed")
)

const (
	velocityWindow   = time.Minute
	dailySpendWindow = 24 * time.Hour
)

// isWithinRollingWindow reports whether ts falls within the inclusive rolling
// window [now - window, +inf). Shared by StateStore and shadowTracker so
// exact-boundary behavior matches identically between enforce and shadow modes.
func isWithinRollingWindow(ts, now int64, window time.Duration) bool {
	return ts >= now-int64(window)
}

// evaluateSpendAddition applies unified checked-int64 spend math and
// fail-closed daily_limit == 0 freeze semantics shared by Enforce and Shadow.
func evaluateSpendAddition(current, amountMinor, dailyLimit int64) (nextTotal int64, allowed bool, overflow bool) {
	if dailyLimit == 0 {
		return current, false, false
	}
	if amountMinor == 0 {
		return current, true, false
	}
	sum, ok := checkedAddInt64(current, amountMinor)
	if !ok {
		return current, false, true
	}
	if sum > dailyLimit {
		return current, false, false
	}
	return sum, true, false
}

type spendEntry struct {
	ID           string      `json:"id"`
	RequestID    string      `json:"request_id,omitempty"`
	Status       SpendStatus `json:"status,omitempty"`
	Timestamp    int64       `json:"ts"` // legacy / effective timestamp (unix nano)
	ReservedAt   int64       `json:"reserved_at,omitempty"`
	DispatchedAt int64       `json:"dispatched_at,omitempty"`
	CommittedAt  int64       `json:"committed_at,omitempty"`
	AmountMinor  int64       `json:"amount_minor"`
	Unit         string      `json:"unit,omitempty"`
}

func (e spendEntry) effectiveTimestamp() int64 {
	if e.CommittedAt > 0 {
		return e.CommittedAt
	}
	if e.DispatchedAt > 0 {
		return e.DispatchedAt
	}
	if e.ReservedAt > 0 {
		return e.ReservedAt
	}
	return e.Timestamp
}

type persistedState struct {
	Version  int                     `json:"version"`
	Requests map[string][]int64      `json:"requests,omitempty"`
	Spends   map[string][]spendEntry `json:"spends,omitempty"`
}

// StateStore tracks rolling per-minute request counts and rolling 24h
// cumulative spend per service. Enforces single-writer file locking and atomic
// durable persistence (CreateTemp + Sync + Close + Rename + dir Sync) BEFORE
// publishing updated in-memory state.
type StateStore struct {
	mu          sync.Mutex
	path        string
	lock        *fileLock
	closed      bool
	brokenErr   error
	now         func() time.Time
	requests    map[string][]int64      // service -> unix nano timestamps (1m window)
	spends      map[string][]spendEntry // service -> spend entries (24h window)
	activeUnits map[string]string       // service -> authoritative enforced accounting unit
	seq         uint64

	// Optional fault-injection hook for tests (runs inside persistSnapshotLocked).
	persistHook func(path string, data []byte) error
}

// OpenState creates an in-memory or exclusively-locked file-backed StateStore.
// On restart recovery:
//   - Pre-existing zero-byte state files fail closed as corrupt.
//   - Orphaned RESERVED entries (never dispatched before crash) are discarded.
//   - Orphaned DISPATCHING entries (in-flight during crash) are conservatively
//     promoted to UNKNOWN so they remain counted against 24h caps until reconciled.
func OpenState(path string) (*StateStore, error) {
	st := &StateStore{
		path:        path,
		now:         time.Now,
		requests:    make(map[string][]int64),
		spends:      make(map[string][]spendEntry),
		activeUnits: make(map[string]string),
	}
	if path == "" {
		return st, nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("policy: create state dir: %w", err)
	}
	fl, err := acquireStateLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	st.lock = fl

	info, statErr := os.Stat(path)
	if statErr == nil {
		if info.Size() == 0 {
			_ = fl.Close()
			return nil, fmt.Errorf("policy: corrupt empty (0-byte) state file %s", path)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			_ = fl.Close()
			return nil, fmt.Errorf("policy: read state file %s: %w", path, err)
		}
		var ps persistedState
		if uerr := json.Unmarshal(raw, &ps); uerr != nil {
			_ = fl.Close()
			return nil, fmt.Errorf("policy: corrupt state file %s: %w", path, uerr)
		}
		if ps.Version != 0 && ps.Version != 1 && ps.Version != 2 {
			_ = fl.Close()
			return nil, fmt.Errorf("policy: unsupported state file version %d in %s", ps.Version, path)
		}
		now := st.now().UnixNano()
		reqCutoff := now - int64(time.Minute)
		spendCutoff := now - int64(24*time.Hour)

		for svc, tsList := range ps.Requests {
			var kept []int64
			for _, ts := range tsList {
				if ts >= reqCutoff {
					kept = append(kept, ts)
				}
			}
			if len(kept) > 0 {
				st.requests[svc] = kept
			}
		}

		needsRecoveryPersist := false
		for svc, entries := range ps.Spends {
			var kept []spendEntry
			var sum int64
			for _, e := range entries {
				if e.AmountMinor < 0 {
					_ = fl.Close()
					return nil, fmt.Errorf("policy: corrupt state file %s: negative spend %d for service %q", path, e.AmountMinor, svc)
				}
				if e.ReservedAt == 0 && e.Timestamp > 0 {
					e.ReservedAt = e.Timestamp
				}
				switch e.Status {
				case "":
					// Legacy v1 entries without status default conservatively to committed.
					e.Status = SpendCommitted
					needsRecoveryPersist = true
				case SpendReserved:
					// Crash before upstream dispatch: release orphaned pre-dispatch capacity.
					needsRecoveryPersist = true
					continue
				case SpendDispatching:
					// Crash while upstream call was in flight: conservatively retain as UNKNOWN.
					e.Status = SpendUnknown
					needsRecoveryPersist = true
				case SpendCommitted, SpendUnknown:
				default:
					_ = fl.Close()
					return nil, fmt.Errorf("policy: corrupt state file %s: unknown spend status %q", path, e.Status)
				}

				if e.effectiveTimestamp() >= spendCutoff {
					var ok bool
					sum, ok = checkedAddInt64(sum, e.AmountMinor)
					if !ok {
						_ = fl.Close()
						return nil, fmt.Errorf("policy: corrupt state file %s: cumulative spend overflow for service %q", path, svc)
					}
					kept = append(kept, e)
				}
			}
			if len(kept) > 0 {
				st.spends[svc] = kept
			}
		}
		if needsRecoveryPersist {
			if err := st.persistSnapshotLocked(st.requests, st.spends); err != nil {
				_ = fl.Close()
				return nil, fmt.Errorf("policy: persist recovered state %s: %w", path, err)
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		_ = fl.Close()
		return nil, fmt.Errorf("policy: stat state file %s: %w", path, statErr)
	}

	return st, nil
}

// Close releases the exclusive state file lock and prevents further mutations.
func (s *StateStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.lock != nil {
		err := s.lock.Close()
		s.lock = nil
		return err
	}
	return nil
}

// CheckAndRecordVelocity enforces rolling 60-second request rate limits and
// durably persists velocity timestamps before updating in-memory state.
func (s *StateStore) CheckAndRecordVelocity(service string, maxPerMin int) (bool, error) {
	if s == nil || maxPerMin <= 0 {
		return true, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return false, err
	}

	now := s.now().UnixNano()
	existing := s.requests[service]
	kept := make([]int64, 0, len(existing)+1)
	for _, t := range existing {
		if isWithinRollingWindow(t, now, velocityWindow) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxPerMin {
		return false, nil
	}
	kept = append(kept, now)

	nextReqs := cloneRequestsWith(s.requests, service, kept)
	if err := s.persistSnapshotLocked(nextReqs, s.spends); err != nil {
		return false, err
	}
	s.requests = nextReqs
	return true, nil
}

// ReserveDailySpend atomically checks rolling 24h cumulative spend against
// dailyLimit (with checked int64 arithmetic and fail-closed dailyLimit == 0
// semantics) and persists a RESERVED entry before updating memory.
func (s *StateStore) ReserveDailySpend(service, requestID string, amountMinor, dailyLimit int64) (string, int64, bool, error) {
	return s.ReserveDailySpendWithUnit(service, requestID, "", amountMinor, dailyLimit)
}

// ReserveDailySpendWithUnit behaves like ReserveDailySpend while also tagging
// the persisted spend entry with its canonical accounting unit signature so
// future hot reloads cannot mix incompatible monetary units in the same ledger.
func (s *StateStore) ReserveDailySpendWithUnit(service, requestID, unit string, amountMinor, dailyLimit int64) (string, int64, bool, error) {
	if s == nil {
		return "", 0, true, nil
	}
	if dailyLimit < 0 {
		return "", 0, false, fmt.Errorf("policy: invalid negative daily_limit %d", dailyLimit)
	}
	if amountMinor < 0 {
		return "", 0, false, fmt.Errorf("policy: invalid negative amount %d", amountMinor)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return "", 0, false, err
	}

	now := s.now().UnixNano()

	// Write-boundary unit invariant #1 (V020-P0-02-A): if an authoritative unit
	// is currently bound for this service, refuse stale in-flight reservations
	// captured under a different accounting unit before touching the ledger.
	if unit != "" {
		if pinned, ok := s.activeUnits[service]; ok && pinned != "" && pinned != unit {
			return "", 0, false, fmt.Errorf("%w: stale request unit %s conflicts with active ledger unit %s for service %q",
				ErrIncompatibleLedgerUnit, unit, pinned, service)
		}
	}

	existing := s.spends[service]
	kept := make([]spendEntry, 0, len(existing)+1)
	var current int64
	for _, e := range existing {
		inWindow := isWithinRollingWindow(e.effectiveTimestamp(), now, dailySpendWindow)
		inFlight := e.Status == SpendReserved || e.Status == SpendDispatching
		if inWindow || inFlight {
			// Write-boundary unit invariant #2 (V020-P0-02-A): never sum or mix
			// active ledger entries recorded under an incompatible or unverified unit.
			if unit != "" {
				if e.Unit == "" {
					return "", current, false, fmt.Errorf("%w: service %q has active untagged legacy ledger entries; migrate legacy state before reserving under %s",
						ErrIncompatibleLedgerUnit, service, unit)
				}
				if e.Unit != unit {
					return "", current, false, fmt.Errorf("%w: service %q has active ledger entry under %s, cannot reserve under %s",
						ErrIncompatibleLedgerUnit, service, e.Unit, unit)
				}
			}
		}
		if inWindow {
			var ok bool
			current, ok = checkedAddInt64(current, e.AmountMinor)
			if !ok {
				return "", current, false, ErrAmountOverflow
			}
			kept = append(kept, e)
		} else if inFlight {
			kept = append(kept, e)
		}
	}

	nextTotal, allowed, overflow := evaluateSpendAddition(current, amountMinor, dailyLimit)
	if overflow {
		return "", current, false, ErrAmountOverflow
	}
	if !allowed {
		return "", current, false, nil
	}
	if amountMinor == 0 {
		return "", current, true, nil
	}

	nextSeq := s.seq + 1
	resID := fmt.Sprintf("%s-%d-%d", service, now, nextSeq)
	kept = append(kept, spendEntry{
		ID:          resID,
		RequestID:   requestID,
		Status:      SpendReserved,
		Timestamp:   now,
		ReservedAt:  now,
		AmountMinor: amountMinor,
		Unit:        unit,
	})

	nextSpends := cloneSpendsWith(s.spends, service, kept)
	if err := s.persistSnapshotLocked(s.requests, nextSpends); err != nil {
		return "", current, false, err
	}
	s.seq = nextSeq
	s.spends = nextSpends
	return resID, nextTotal, true, nil
}

// CheckServiceUnitCompatibility verifies that all active (in-window or
// in-flight) spend entries persisted for service are compatible with
// expectedUnit. For legacy v0.1.0 entries lacking a stored Unit tag,
// compatibility is accepted only when a trusted legacyKnownUnit is supplied
// and matches expectedUnit; callers at startup MUST pass legacyKnownUnit="".
func (s *StateStore) CheckServiceUnitCompatibility(service, expectedUnit, legacyKnownUnit string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkServiceUnitCompatibilityLocked(service, expectedUnit, legacyKnownUnit, s.now().UnixNano())
}

func (s *StateStore) checkServiceUnitCompatibilityLocked(service, expectedUnit, legacyKnownUnit string, now int64) error {
	for _, e := range s.spends[service] {
		active := isWithinRollingWindow(e.effectiveTimestamp(), now, dailySpendWindow) ||
			e.Status == SpendReserved || e.Status == SpendDispatching
		if !active {
			continue
		}
		if e.Unit != "" {
			if e.Unit != expectedUnit {
				return fmt.Errorf("%w: service %q has active ledger entries recorded under %s, cannot load with %s",
					ErrIncompatibleLedgerUnit, service, e.Unit, expectedUnit)
			}
			continue
		}
		if legacyKnownUnit == "" || legacyKnownUnit != expectedUnit {
			return fmt.Errorf("%w: service %q has active legacy (v0.1.x) ledger entries without a stored accounting unit; confirm your policy matches the historical unit and run once with --migrate-legacy-state-units (or wait for the 24h rolling window to expire)",
				ErrIncompatibleLedgerUnit, service)
		}
	}
	return nil
}

// BindEnforcedUnits atomically validates all active ledger entries against the
// enforced service accounting units (with zero implicit trust for untagged
// legacy entries) and pins those units as authoritative inside StateStore so
// stale in-flight requests from prior snapshots cannot write conflicting units.
func (s *StateStore) BindEnforcedUnits(units map[string]string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}
	now := s.now().UnixNano()
	for svc, expectedUnit := range units {
		if err := s.checkServiceUnitCompatibilityLocked(svc, expectedUnit, "", now); err != nil {
			return err
		}
	}
	next := make(map[string]string, len(units))
	for k, v := range units {
		next[k] = v
	}
	s.activeUnits = next
	return nil
}

// MigrateLegacyUnits explicitly stamps the operator-attested accounting unit
// onto active untagged (v0.1.x) spend entries and atomically persists the
// upgraded ledger under the exclusive file lock before returning (V020-P0-02-B).
// Already-tagged entries are never overwritten and fail closed if they conflict.
func (s *StateStore) MigrateLegacyUnits(units map[string]string) (int, error) {
	if s == nil {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return 0, err
	}

	now := s.now().UnixNano()
	nextSpends := make(map[string][]spendEntry, len(s.spends))
	migrated := 0

	for svc, entries := range s.spends {
		kept := make([]spendEntry, 0, len(entries))
		for _, e := range entries {
			active := isWithinRollingWindow(e.effectiveTimestamp(), now, dailySpendWindow) ||
				e.Status == SpendReserved || e.Status == SpendDispatching
			if !active {
				continue
			}
			if e.Unit == "" {
				targetUnit := units[svc]
				if targetUnit == "" {
					return 0, fmt.Errorf("%w: cannot migrate active legacy ledger entries for service %q without an enforced daily_limit policy declaring its accounting unit",
						ErrIncompatibleLedgerUnit, svc)
				}
				e.Unit = targetUnit
				migrated++
			} else if targetUnit := units[svc]; targetUnit != "" && e.Unit != targetUnit {
				return 0, fmt.Errorf("%w: service %q already has tagged ledger entries under %s, cannot migrate to %s",
					ErrIncompatibleLedgerUnit, svc, e.Unit, targetUnit)
			}
			kept = append(kept, e)
		}
		if len(kept) > 0 {
			nextSpends[svc] = kept
		}
	}

	if migrated == 0 {
		return 0, nil
	}
	if err := s.persistSnapshotLocked(s.requests, nextSpends); err != nil {
		return 0, err
	}
	s.spends = nextSpends
	return migrated, nil
}

// MarkDispatched transitions a RESERVED entry to DISPATCHING before sending the
// upstream HTTP request so subsequent ambiguous network errors never refund it.
func (s *StateStore) MarkDispatched(service, reservationID string) error {
	return s.transitionSpend(service, reservationID, SpendDispatching)
}

// MarkCommitted transitions a DISPATCHING entry to COMMITTED once an upstream
// response is received.
func (s *StateStore) MarkCommitted(service, reservationID string) error {
	return s.transitionSpend(service, reservationID, SpendCommitted)
}

// MarkUnknown transitions a DISPATCHING entry to UNKNOWN when upstream delivery
// outcome is uncertain (e.g. EOF/timeout after send); the spend stays reserved.
func (s *StateStore) MarkUnknown(service, reservationID string) error {
	return s.transitionSpend(service, reservationID, SpendUnknown)
}

func isValidSpendTransition(from, to SpendStatus) bool {
	if from == to {
		return true // idempotent retry of the same state
	}
	switch from {
	case SpendReserved:
		return to == SpendDispatching
	case SpendDispatching:
		return to == SpendCommitted || to == SpendUnknown
	default:
		return false
	}
}

func (s *StateStore) transitionSpend(service, reservationID string, nextStatus SpendStatus) error {
	if s == nil || reservationID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}

	existing := s.spends[service]
	idx := -1
	for i, e := range existing {
		if e.ID == reservationID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrSpendNotFound, reservationID)
	}
	curStatus := existing[idx].Status
	if !isValidSpendTransition(curStatus, nextStatus) {
		return fmt.Errorf("%w: %s -> %s for %s", ErrInvalidSpendTransition, curStatus, nextStatus, reservationID)
	}
	if curStatus == nextStatus {
		return nil
	}

	updated := make([]spendEntry, len(existing))
	copy(updated, existing)
	now := s.now().UnixNano()
	updated[idx].Status = nextStatus
	updated[idx].Timestamp = now
	switch nextStatus {
	case SpendDispatching:
		updated[idx].DispatchedAt = now
	case SpendCommitted:
		updated[idx].CommittedAt = now
	}

	nextSpends := cloneSpendsWith(s.spends, service, updated)
	if err := s.persistSnapshotLocked(s.requests, nextSpends); err != nil {
		return err
	}
	s.spends = nextSpends
	return nil
}

// ReleaseSpend refunds a RESERVED spend entry when a request is rejected before
// upstream dispatch (e.g. HITL denial, missing secret, pre-dispatch audit error).
// Refuses to refund entries already in DISPATCHING/COMMITTED/UNKNOWN state.
func (s *StateStore) ReleaseSpend(service, reservationID string) error {
	if s == nil || reservationID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}

	existing := s.spends[service]
	idx := -1
	for i, e := range existing {
		if e.ID == reservationID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrSpendNotFound, reservationID)
	}
	if existing[idx].Status != SpendReserved {
		return fmt.Errorf("%w: entry %s is %s", ErrSpendCannotRelease, reservationID, existing[idx].Status)
	}

	updated := make([]spendEntry, 0, len(existing)-1)
	updated = append(updated, existing[:idx]...)
	updated = append(updated, existing[idx+1:]...)

	nextSpends := cloneSpendsWith(s.spends, service, updated)
	if err := s.persistSnapshotLocked(s.requests, nextSpends); err != nil {
		return err
	}
	s.spends = nextSpends
	return nil
}

// DailySpendSnapshot returns the current rolling 24h cumulative spend for service.
func (s *StateStore) DailySpendSnapshot(service string) int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := s.now().UnixNano() - int64(24*time.Hour)
	var sum int64
	for _, e := range s.spends[service] {
		if e.effectiveTimestamp() >= cutoff {
			sum += e.AmountMinor
		}
	}
	return sum
}

// SpendStatusOf returns the recorded status of a reservation ID (useful for tests/diagnostics).
func (s *StateStore) SpendStatusOf(service, reservationID string) (SpendStatus, bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.spends[service] {
		if e.ID == reservationID {
			return e.Status, true
		}
	}
	return "", false
}

// CheckWritable reports whether the StateStore is healthy and accepting
// financial state operations (returns ErrStateClosed or ErrStateBroken when
// the store entered fail-closed mode after a persistence failure).
func (s *StateStore) CheckWritable() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkWritableLocked()
}

// BrokenErr returns the non-nil persistence error if the store entered fail-closed mode.
func (s *StateStore) BrokenErr() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.brokenErr
}

func (s *StateStore) checkWritableLocked() error {
	if s.closed {
		return ErrStateClosed
	}
	if s.brokenErr != nil {
		return fmt.Errorf("%w: %v", ErrStateBroken, s.brokenErr)
	}
	return nil
}

func (s *StateStore) persistSnapshotLocked(reqs map[string][]int64, spends map[string][]spendEntry) (err error) {
	if s.path == "" && s.persistHook == nil {
		return nil
	}
	// Centralize fail-closed ledger lock-out across ALL six persistence paths
	// (CheckAndRecordVelocity, ReserveDailySpend, MarkDispatched, MarkCommitted,
	// MarkUnknown, ReleaseSpend) on any real persistence failure (fixes RC-P0-01).
	// Ignorable platform dir-sync errors (e.g. ENOTSUP/EINVAL) already return nil
	// from syncDirectory and do not trip brokenErr.
	defer func() {
		if err != nil && s.brokenErr == nil {
			s.brokenErr = err
		}
	}()

	data, err := json.MarshalIndent(persistedState{
		Version:  2,
		Requests: reqs,
		Spends:   spends,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("policy: marshal state: %w", err)
	}
	if s.persistHook != nil {
		if err := s.persistHook(s.path, data); err != nil {
			return err
		}
		if s.path == "" {
			return nil
		}
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy: create state dir: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, ".wirefuse-state-*.tmp")
	if err != nil {
		return fmt.Errorf("policy: create temp state file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanupTmp()
		return fmt.Errorf("policy: chmod temp state file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		cleanupTmp()
		return fmt.Errorf("policy: write temp state file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		return fmt.Errorf("policy: sync temp state file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("policy: close temp state file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("policy: rename state file: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return err
	}
	return nil
}

func cloneRequestsWith(src map[string][]int64, svc string, entries []int64) map[string][]int64 {
	dst := make(map[string][]int64, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	if len(entries) == 0 {
		delete(dst, svc)
	} else {
		dst[svc] = entries
	}
	return dst
}

func cloneSpendsWith(src map[string][]spendEntry, svc string, entries []spendEntry) map[string][]spendEntry {
	dst := make(map[string][]spendEntry, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	if len(entries) == 0 {
		delete(dst, svc)
	} else {
		dst[svc] = entries
	}
	return dst
}

func checkedAddInt64(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}
