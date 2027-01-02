package policy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FormatLedgerKey produces a canonical, unambiguous StateStore ledger key for
// (service, agentID, currency). When agentID and currency are both empty, the
// bare service name is returned for 100% backward compatibility with v0.1/v0.2.
func FormatLedgerKey(service, agentID, currency string) string {
	key := service
	if agentID != "" {
		key += "|agent=" + agentID
	}
	if currency != "" {
		key += "|cur=" + strings.ToUpper(strings.TrimSpace(currency))
	}
	return key
}

// ParseLedgerKey splits a composite ledger key back into (service, agentID, currency).
func ParseLedgerKey(key string) (service, agentID, currency string) {
	parts := strings.Split(key, "|")
	service = parts[0]
	for _, p := range parts[1:] {
		if strings.HasPrefix(p, "agent=") {
			agentID = strings.TrimPrefix(p, "agent=")
		} else if strings.HasPrefix(p, "cur=") {
			currency = strings.TrimPrefix(p, "cur=")
		}
	}
	return service, agentID, currency
}

// LedgerUnitScope strips any per-agent qualifier from ledgerKey so all agents
// sharing the same (service, currency) bucket share one authoritative
// accounting unit check.
func LedgerUnitScope(ledgerKey string) string {
	svc, _, cur := ParseLedgerKey(ledgerKey)
	return FormatLedgerKey(svc, "", cur)
}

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

// isSpendEntryActive is the single source of truth for whether a spend ledger
// entry actively occupies daily-limit capacity, unit-compatibility checks,
// snapshot reporting, and checkpoint/WAL retention (fixes V040-P0-01).
//
// In-flight entries (RESERVED and DISPATCHING) remain executable until
// transitioned or released, so they MUST always remain active and counted even
// when an approval hold exceeds 24 hours. Terminal entries (COMMITTED/UNKNOWN)
// expire once their effectiveTimestamp leaves the rolling 24h window.
func isSpendEntryActive(e spendEntry, now int64) bool {
	return e.Status == SpendReserved || e.Status == SpendDispatching ||
		isWithinRollingWindow(e.effectiveTimestamp(), now, dailySpendWindow)
}

func pruneVelocityBucket(entries []int64, now int64) []int64 {
	if len(entries) == 0 {
		return nil
	}
	kept := make([]int64, 0, len(entries))
	for _, ts := range entries {
		if isWithinRollingWindow(ts, now, velocityWindow) {
			kept = append(kept, ts)
		}
	}
	return kept
}

func pruneSpendBucket(entries []spendEntry, now int64) []spendEntry {
	if len(entries) == 0 {
		return nil
	}
	kept := make([]spendEntry, 0, len(entries))
	for _, e := range entries {
		if isSpendEntryActive(e, now) {
			kept = append(kept, e)
		}
	}
	return kept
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

// PendingMigration records a crash-safe 2-phase marker persisted atomically
// alongside stamped legacy spend entries so that an audit-write failure or
// crash between state persistence and audit logging can be reconciled
// idempotently on restart without losing the migration audit event
// (V020-P1-FINAL-01).
type PendingMigration struct {
	ID        string            `json:"id"`
	Migrated  int               `json:"migrated"`
	Services  map[string]string `json:"services,omitempty"`
	CreatedAt int64             `json:"created_at"`
}

func clonePendingMigration(pm *PendingMigration) *PendingMigration {
	if pm == nil {
		return nil
	}
	cp := *pm
	if len(pm.Services) > 0 {
		cp.Services = make(map[string]string, len(pm.Services))
		for k, v := range pm.Services {
			cp.Services[k] = v
		}
	}
	return &cp
}

func newMigrationID() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("policy: generate migration id: %w", err)
	}
	return "mig_" + hex.EncodeToString(buf[:]), nil
}

type persistedState struct {
	Version          int                     `json:"version"`
	WALEpoch         uint64                  `json:"wal_epoch,omitempty"`
	WALSeq           uint64                  `json:"wal_seq,omitempty"`
	LastSpendSeq     uint64                  `json:"last_spend_seq,omitempty"`
	MaxLogicalTS     int64                   `json:"max_logical_ts,omitempty"`
	Requests         map[string][]int64      `json:"requests,omitempty"`
	Spends           map[string][]spendEntry `json:"spends,omitempty"`
	PendingMigration *PendingMigration       `json:"pending_migration,omitempty"`
}

// ServiceLedgerSpec captures the authoritative enforced accounting schema for
// one service inside StateStore so write-boundary, startup, hot-reload, and
// legacy migration checks enforce identical currency-mode, agent-mode, scope,
// and unit invariants in a single O(K) pass (V030-P0-01, V030-P1-02, V030-P1-04, V030-P2-10).
type ServiceLedgerSpec struct {
	HasDailyLimit    bool
	PerCurrency      bool
	PerAgent         bool
	EnforceAgentMode bool
	HasVelocity      bool
	ScopeUnits       map[string]string // allowed unitScope ("svc" or "svc|cur=XXX") -> canonical unit
}

func cloneServiceLedgerSpecs(src map[string]ServiceLedgerSpec) map[string]ServiceLedgerSpec {
	dst := make(map[string]ServiceLedgerSpec, len(src))
	for k, v := range src {
		cp := v
		if len(v.ScopeUnits) > 0 {
			cp.ScopeUnits = make(map[string]string, len(v.ScopeUnits))
			for sk, sv := range v.ScopeUnits {
				cp.ScopeUnits[sk] = sv
			}
		}
		dst[k] = cp
	}
	return dst
}

func deriveSpecsFromUnits(units map[string]string) map[string]ServiceLedgerSpec {
	specs := make(map[string]ServiceLedgerSpec)
	for scope, unit := range units {
		baseSvc, _, cur := ParseLedgerKey(scope)
		spec, ok := specs[baseSvc]
		if !ok {
			spec = ServiceLedgerSpec{
				HasDailyLimit: true,
				PerCurrency:   cur != "",
				ScopeUnits:    make(map[string]string),
			}
		}
		if cur != "" {
			spec.PerCurrency = true
		}
		spec.ScopeUnits[scope] = unit
		specs[baseSvc] = spec
	}
	return specs
}

// StateStore tracks rolling per-minute request counts and rolling 24h
// cumulative spend per service. Enforces single-writer file locking and atomic
// durable persistence (CreateTemp + Sync + Close + Rename + dir Sync) BEFORE
// publishing updated in-memory state.
type StateStore struct {
	mu                 sync.Mutex
	path               string
	lock               *fileLock
	walFile            *os.File
	walOpenedPath      string
	walFileInfo        os.FileInfo
	walEpoch           uint64
	walSeq             uint64
	walOps             int
	walBytes           int64
	compactions        uint64
	compactMaxOps      int
	compactMaxBytes    int64
	closed             bool
	brokenErr          error
	now                func() time.Time
	maxObservedTS      int64                        // maximum logical timestamp observed by any read, bind, or write (fixes V040-P2-02)
	persistedLogicalTS int64                        // maximum logical timestamp durably committed on disk (WAL or checkpoint)
	requests           map[string][]int64           // ledgerKey -> unix nano timestamps (1m window)
	spends             map[string][]spendEntry      // ledgerKey -> spend entries (24h window)
	activeUnits        map[string]string            // unitScope -> authoritative enforced accounting unit
	activeSpecs        map[string]ServiceLedgerSpec // baseService -> authoritative enforced mode & allowed scopes
	specsBound         bool                         // true once BindEnforcedSpecs pins full enforced service set
	pendingMigration   *PendingMigration            // non-nil until STATE_LEGACY_UNITS_MIGRATED is durably audited
	seq                uint64

	// Optional fault-injection hook for tests (runs inside appendWALLocked and writeCheckpointLocked).
	persistHook func(path string, data []byte) error
}

// OpenState creates an in-memory or exclusively-locked WAL-backed StateStore.
// On restart recovery:
//   - Pre-existing zero-byte state files or corrupt WAL records fail closed.
//   - Valid <path>.wal records for the active checkpoint epoch are strictly
//     CRC32-verified and replayed in strictly contiguous sequence order.
//   - Orphaned RESERVED entries (never dispatched before crash) are discarded.
//   - Orphaned DISPATCHING entries (in-flight during crash) are conservatively
//     promoted to UNKNOWN so they remain counted against 24h caps until reconciled.
func OpenState(path string) (*StateStore, error) {
	return OpenStateWithClock(path, nil)
}

// OpenStateWithClock behaves like OpenState while using nowFn (defaulting to
// time.Now when nil) as the authoritative clock for rolling-window accounting
// and recovery.
func OpenStateWithClock(path string, nowFn func() time.Time) (*StateStore, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	st := &StateStore{
		path:            path,
		now:             nowFn,
		compactMaxOps:   defaultWALCompactMaxOps,
		compactMaxBytes: defaultWALCompactMaxBytes,
		requests:        make(map[string][]int64),
		spends:          make(map[string][]spendEntry),
		activeUnits:     make(map[string]string),
		activeSpecs:     make(map[string]ServiceLedgerSpec),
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

	rawReqs := make(map[string][]int64)
	rawSpends := make(map[string][]spendEntry)
	hasCheckpoint := false
	var checkpointEpoch, checkpointSeq, checkpointSpendSeq uint64
	var maxObservedTS int64

	info, statErr := os.Stat(path)
	if statErr == nil {
		hasCheckpoint = true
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
		if ps.PendingMigration != nil {
			if ps.PendingMigration.ID == "" || ps.PendingMigration.Migrated <= 0 {
				_ = fl.Close()
				return nil, fmt.Errorf("policy: corrupt state file %s: invalid pending_migration marker", path)
			}
			st.pendingMigration = clonePendingMigration(ps.PendingMigration)
		}
		checkpointEpoch = ps.WALEpoch
		checkpointSeq = ps.WALSeq
		checkpointSpendSeq = ps.LastSpendSeq
		if ps.MaxLogicalTS > maxObservedTS {
			maxObservedTS = ps.MaxLogicalTS
		}
		for svc, tsList := range ps.Requests {
			rawReqs[svc] = append([]int64(nil), tsList...)
			for _, ts := range tsList {
				if ts > maxObservedTS {
					maxObservedTS = ts
				}
			}
		}
		for svc, entries := range ps.Spends {
			rawSpends[svc] = append([]spendEntry(nil), entries...)
			for _, e := range entries {
				if ts := e.effectiveTimestamp(); ts > maxObservedTS {
					maxObservedTS = ts
				}
				if e.Timestamp > maxObservedTS {
					maxObservedTS = e.Timestamp
				}
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		_ = fl.Close()
		return nil, fmt.Errorf("policy: stat state file %s: %w", path, statErr)
	}

	replayedOps, lastSeq, maxWALSpendSeq, maxWALTS, walBytes, walInfo, walErr := replayWALFile(st.walPath(), hasCheckpoint, checkpointEpoch, checkpointSeq, rawReqs, rawSpends)
	if walErr != nil {
		_ = fl.Close()
		return nil, walErr
	}
	if maxWALTS > maxObservedTS {
		maxObservedTS = maxWALTS
	}
	st.walEpoch = checkpointEpoch
	st.walSeq = lastSeq
	minSpendSeq := checkpointSpendSeq
	if lastSeq > minSpendSeq {
		minSpendSeq = lastSeq
	}
	if maxWALSpendSeq > minSpendSeq {
		minSpendSeq = maxWALSpendSeq
	}
	st.seq = maxLoadedSpendSeq(minSpendSeq, rawSpends)
	st.walOps = replayedOps
	st.walBytes = walBytes
	st.walFileInfo = walInfo
	st.maxObservedTS = maxObservedTS
	st.persistedLogicalTS = maxObservedTS

	if hasCheckpoint || replayedOps > 0 {
		now := st.observeNowLocked()
		reqCutoff := now - int64(time.Minute)
		spendCutoff := now - int64(24*time.Hour)

		needsRecoveryPersist := false
		for svc, tsList := range rawReqs {
			var kept []int64
			for _, ts := range tsList {
				if ts >= reqCutoff {
					kept = append(kept, ts)
				} else {
					needsRecoveryPersist = true
				}
			}
			if len(kept) > 0 {
				st.requests[svc] = kept
			}
		}

		for svc, entries := range rawSpends {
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
				} else {
					needsRecoveryPersist = true
				}
			}
			if len(kept) > 0 {
				st.spends[svc] = kept
			}
		}
		if needsRecoveryPersist || st.walOps >= st.compactMaxOps || st.walBytes >= st.compactMaxBytes {
			if st.walEpoch == math.MaxUint64 {
				_ = fl.Close()
				return nil, fmt.Errorf("policy: WAL epoch overflow during recovery of %s", path)
			}
			if err := st.writeCheckpointLocked(st.walEpoch+1, st.walSeq, st.seq, now, st.requests, st.spends, st.pendingMigration); err != nil {
				_ = fl.Close()
				return nil, fmt.Errorf("policy: persist recovered state %s: %w", path, err)
			}
			st.markPersistedTSLocked(now)
		}
	}

	return st, nil
}

// Close flushes any pending WAL entries into a clean compacted checkpoint (when
// healthy), closes the WAL file, releases the exclusive state file lock, and
// prevents further mutations.
func (s *StateStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	var errs []error
	if s.path != "" && s.brokenErr == nil && (s.walOps > 0 || len(s.requests) > 0 || len(s.spends) > 0) {
		now := s.observeNowLocked()
		if s.walOps > 0 || s.hasExpiredEntriesLocked(now) {
			if s.walEpoch == math.MaxUint64 {
				errs = append(errs, errors.New("policy: WAL epoch overflow on close compaction"))
			} else {
				prunedReqs, prunedSpends := s.pruneForCheckpointLocked(s.requests, s.spends, now)
				if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, s.seq, now, prunedReqs, prunedSpends, s.pendingMigration); err != nil {
					errs = append(errs, err)
				} else {
					s.markPersistedTSLocked(now)
					s.requests = prunedReqs
					s.spends = prunedSpends
				}
			}
		}
	}
	if s.walFile != nil {
		if err := s.walFile.Close(); err != nil {
			errs = append(errs, err)
		}
		s.walFile = nil
		s.walOpenedPath = ""
	}
	s.walFileInfo = nil
	s.closed = true
	if s.lock != nil {
		if err := s.lock.Close(); err != nil {
			errs = append(errs, err)
		}
		s.lock = nil
	}
	return errors.Join(errs...)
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
	if s.pendingMigration != nil {
		return false, fmt.Errorf("%w: pending legacy migration %s has not completed audit reconciliation",
			ErrIncompatibleLedgerUnit, s.pendingMigration.ID)
	}
	baseSvc, agentID, _ := ParseLedgerKey(service)
	if spec, bound := s.activeSpecs[baseSvc]; bound && spec.HasVelocity {
		if spec.EnforceAgentMode && (agentID != "") != spec.PerAgent {
			return false, fmt.Errorf("%w: velocity ledger key %q conflicts with active principal mode (per_agent=%v) for service %q",
				ErrIncompatibleLedgerUnit, service, spec.PerAgent, baseSvc)
		}
	} else if s.specsBound {
		return false, fmt.Errorf("%w: service %q is no longer bound for enforced velocity tracking",
			ErrIncompatibleLedgerUnit, baseSvc)
	}

	now := s.observeNowLocked()
	kept := pruneVelocityBucket(s.requests[service], now)
	if len(kept) >= maxPerMin {
		return false, nil
	}
	kept = append(kept, now)

	nextReqs := cloneRequestsWith(s.requests, service, kept)
	outReqs, outSpends, err := s.persistMutationLocked(walRecord{
		Op:        walOpVelocity,
		Service:   service,
		Timestamp: now,
	}, s.seq, now, nextReqs, s.spends, s.pendingMigration)
	if err != nil {
		return false, err
	}
	s.markPersistedTSLocked(now)
	s.requests = outReqs
	s.spends = outSpends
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
	if s.pendingMigration != nil {
		return "", 0, false, fmt.Errorf("%w: pending legacy migration %s has not completed audit reconciliation",
			ErrIncompatibleLedgerUnit, s.pendingMigration.ID)
	}

	now := s.observeNowLocked()

	// Write-boundary unit & schema invariant #1 (V020-P0-02-A, V030-P0-01, V030-P1-02):
	// Under s.mu, validate the target ledger key against BOTH the service-level
	// authoritative ledger spec (single-currency vs per-currency, anonymous vs
	// per-agent, allowed scope set) AND the scope's exact accounting unit. This
	// closes in-flight TOCTOU splits across mode switches even when the ledger
	// was empty at reload time.
	baseSvc, agentID, cur := ParseLedgerKey(service)
	unitScope := FormatLedgerKey(baseSvc, "", cur)
	if spec, bound := s.activeSpecs[baseSvc]; bound && spec.HasDailyLimit {
		if (cur != "") != spec.PerCurrency {
			return "", 0, false, fmt.Errorf("%w: stale ledger key %q conflicts with active currency mode (per_currency=%v) for service %q",
				ErrIncompatibleLedgerUnit, service, spec.PerCurrency, baseSvc)
		}
		if spec.EnforceAgentMode && (agentID != "") != spec.PerAgent {
			return "", 0, false, fmt.Errorf("%w: stale ledger key %q conflicts with active principal mode (per_agent=%v) for service %q",
				ErrIncompatibleLedgerUnit, service, spec.PerAgent, baseSvc)
		}
		expectedUnit, allowedScope := spec.ScopeUnits[unitScope]
		if !allowedScope {
			return "", 0, false, fmt.Errorf("%w: ledger scope %q is not active for service %q",
				ErrIncompatibleLedgerUnit, unitScope, baseSvc)
		}
		if unit == "" || unit != expectedUnit {
			return "", 0, false, fmt.Errorf("%w: reservation unit %q conflicts with active ledger unit %s for scope %q",
				ErrIncompatibleLedgerUnit, unit, expectedUnit, unitScope)
		}
	} else if s.specsBound {
		return "", 0, false, fmt.Errorf("%w: service %q is no longer bound for enforced daily_limit reservations",
			ErrIncompatibleLedgerUnit, baseSvc)
	} else if pinned, ok := s.activeUnits[unitScope]; ok && pinned != "" && pinned != unit {
		return "", 0, false, fmt.Errorf("%w: reservation unit %q conflicts with active ledger unit %s for scope %q",
			ErrIncompatibleLedgerUnit, unit, pinned, unitScope)
	}

	existing := s.spends[service]
	kept := make([]spendEntry, 0, len(existing)+1)
	var current int64
	for _, e := range existing {
		if !isSpendEntryActive(e, now) {
			continue
		}
		// Write-boundary unit invariant #2 (V020-P0-02-A): never sum or mix
		// active ledger entries recorded under an incompatible or unverified
		// unit, and never accept an empty-unit write over tagged entries.
		if unit != "" {
			if e.Unit == "" {
				return "", current, false, fmt.Errorf("%w: service %q has active untagged legacy ledger entries; migrate legacy state before reserving under %s",
					ErrIncompatibleLedgerUnit, service, unit)
			}
			if e.Unit != unit {
				return "", current, false, fmt.Errorf("%w: service %q has active ledger entry under %s, cannot reserve under %s",
					ErrIncompatibleLedgerUnit, service, e.Unit, unit)
			}
		} else if e.Unit != "" {
			return "", current, false, fmt.Errorf("%w: service %q has active tagged ledger entry under %s, cannot reserve with empty unit",
				ErrIncompatibleLedgerUnit, service, e.Unit)
		}

		// Every active entry (both in-window terminal and any still-executable
		// RESERVED/DISPATCHING entry regardless of hold age) counts once
		// toward rolling 24h capacity (fixes V040-P0-01).
		var ok bool
		current, ok = checkedAddInt64(current, e.AmountMinor)
		if !ok {
			return "", current, false, ErrAmountOverflow
		}
		kept = append(kept, e)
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
	if s.seq == math.MaxUint64 {
		return "", current, false, errors.New("policy: spend reservation sequence overflow")
	}

	nextSeq := s.seq + 1
	resID := fmt.Sprintf("%s-%d-%d", service, now, nextSeq)
	entry := spendEntry{
		ID:          resID,
		RequestID:   requestID,
		Status:      SpendReserved,
		Timestamp:   now,
		ReservedAt:  now,
		AmountMinor: amountMinor,
		Unit:        unit,
	}
	kept = append(kept, entry)

	nextSpends := cloneSpendsWith(s.spends, service, kept)
	outReqs, outSpends, err := s.persistMutationLocked(walRecord{
		Op:        walOpReserve,
		Service:   service,
		Timestamp: now,
		Entry:     &entry,
	}, nextSeq, now, s.requests, nextSpends, s.pendingMigration)
	if err != nil {
		return "", current, false, err
	}
	s.markPersistedTSLocked(now)
	s.seq = nextSeq
	s.requests = outReqs
	s.spends = outSpends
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
	return s.checkServiceUnitCompatibilityLocked(service, expectedUnit, legacyKnownUnit, s.observeNowLocked())
}

func (s *StateStore) checkServiceUnitCompatibilityLocked(unitScope, expectedUnit, legacyKnownUnit string, now int64) error {
	keys := make([]string, 0, len(s.spends))
	for k := range s.spends {
		if LedgerUnitScope(k) == unitScope {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, e := range s.spends[k] {
			if !isSpendEntryActive(e, now) {
				continue
			}
			if e.Unit != "" {
				if e.Unit != expectedUnit {
					return fmt.Errorf("%w: ledger key %q has active ledger entries recorded under %s, cannot load with %s",
						ErrIncompatibleLedgerUnit, k, e.Unit, expectedUnit)
				}
				continue
			}
			if legacyKnownUnit == "" || legacyKnownUnit != expectedUnit {
				return fmt.Errorf("%w: ledger key %q has active legacy (v0.1.x) ledger entries without a stored accounting unit; confirm your policy matches the historical unit and run once with --migrate-legacy-state-units (or wait for the 24h rolling window to expire)",
					ErrIncompatibleLedgerUnit, k)
			}
		}
	}
	return nil
}

// CheckActiveLedgerScopesMatch rejects hot reloads or startups that switch an
// enforced service between bare single-currency ("svc") and per-currency
// ("svc|cur=XXX") ledger schemas while active 24h spend entries still exist
// under the old schema (preventing silent daily cap resets).
func (s *StateStore) CheckActiveLedgerScopesMatch(enforcedServices map[string]struct{}, expectedUnits map[string]string) error {
	if s == nil || len(enforcedServices) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkActiveLedgerScopesMatchLocked(enforcedServices, expectedUnits, s.observeNowLocked())
}

func (s *StateStore) checkActiveLedgerScopesMatchLocked(enforcedServices map[string]struct{}, expectedUnits map[string]string, now int64) error {
	keys := make([]string, 0, len(s.spends))
	for k := range s.spends {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		baseSvc, _, _ := ParseLedgerKey(k)
		if _, enforced := enforcedServices[baseSvc]; !enforced {
			continue
		}
		scope := LedgerUnitScope(k)
		if _, ok := expectedUnits[scope]; ok {
			continue
		}
		for _, e := range s.spends[k] {
			if isSpendEntryActive(e, now) {
				return fmt.Errorf("%w: active ledger key %q (scope %q) is incompatible with reloaded currency schema for service %q; drain or wait for 24h expiry before switching currency_limits mode",
					ErrIncompatibleLedgerUnit, k, scope, baseSvc)
			}
		}
	}
	return nil
}

// PendingMigration returns a defensive copy of any unacknowledged legacy unit
// migration marker awaiting durable audit reconciliation, or nil if none.
func (s *StateStore) PendingMigration() *PendingMigration {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return clonePendingMigration(s.pendingMigration)
}

// ClearPendingMigration atomically clears the crash-recovery migration marker
// after the corresponding STATE_LEGACY_UNITS_MIGRATED audit event has been
// durably persisted (V020-P1-FINAL-01 & V020-R4-P3-01).
func (s *StateStore) ClearPendingMigration(migrationID string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}
	if s.pendingMigration == nil {
		return nil
	}
	if migrationID == "" || s.pendingMigration.ID != migrationID {
		return fmt.Errorf("policy: pending migration ID mismatch: active=%q clear=%q", s.pendingMigration.ID, migrationID)
	}
	if s.walEpoch == math.MaxUint64 {
		return errors.New("policy: WAL epoch overflow clearing pending migration")
	}
	now := s.observeNowLocked()
	if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, s.seq, now, s.requests, s.spends, nil); err != nil {
		return err
	}
	s.markPersistedTSLocked(now)
	s.pendingMigration = nil
	return nil
}

// ValidateNoActiveLegacyUnits scans EVERY service persisted in StateStore
// (regardless of whether the service is currently in shadow mode, removed from
// policy, or no longer declares daily_limit) and fails closed if any active
// (within 24h or in-flight) untagged v0.1.x spend entry remains (V020-P0-02-B1).
func (s *StateStore) ValidateNoActiveLegacyUnits() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}
	if s.pendingMigration != nil {
		return fmt.Errorf("%w: pending legacy migration %s has not completed audit reconciliation",
			ErrIncompatibleLedgerUnit, s.pendingMigration.ID)
	}
	now := s.observeNowLocked()
	svcs := make([]string, 0, len(s.spends))
	for svc := range s.spends {
		svcs = append(svcs, svc)
	}
	sort.Strings(svcs)
	for _, svc := range svcs {
		for _, e := range s.spends[svc] {
			if isSpendEntryActive(e, now) && e.Unit == "" {
				return fmt.Errorf("%w: service %q has active legacy (v0.1.x) ledger entries without a stored accounting unit; confirm your policy declares an enforced daily_limit with the matching historical unit and run once with --migrate-legacy-state-units (or wait for the 24h rolling window to expire)",
					ErrIncompatibleLedgerUnit, svc)
			}
		}
	}
	return nil
}

// CheckSpecsCompatibility validates all active persisted spend and velocity
// keys against specs after sorting keys in a single linear pass (O(K log K + E),
// eliminating O(S * K) rescans; V030-P0-01, V030-P1-02, V030-P2-10).
func (s *StateStore) CheckSpecsCompatibility(specs map[string]ServiceLedgerSpec, legacyKnownUnits map[string]string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return validateSpecsAgainstStateLocked(s.spends, s.requests, specs, legacyKnownUnits, s.observeNowLocked())
}

// validateSpecsAgainstStateLocked validates every active spend entry and
// velocity window against specs in a single linear pass over sorted keys
// (O(K log K + E), eliminating O(S * K) repeated ledger scans; V030-P2-10).
func validateSpecsAgainstStateLocked(
	spends map[string][]spendEntry,
	reqs map[string][]int64,
	specs map[string]ServiceLedgerSpec,
	legacyKnownUnits map[string]string,
	now int64,
) error {
	if len(specs) == 0 {
		return nil
	}

	spendKeys := make([]string, 0, len(spends))
	for k := range spends {
		spendKeys = append(spendKeys, k)
	}
	sort.Strings(spendKeys)
	for _, k := range spendKeys {
		baseSvc, agentID, cur := ParseLedgerKey(k)
		spec, enforced := specs[baseSvc]
		if !enforced || !spec.HasDailyLimit {
			continue
		}
		scope := FormatLedgerKey(baseSvc, "", cur)
		expectedUnit, allowedScope := spec.ScopeUnits[scope]
		for _, e := range spends[k] {
			if !isSpendEntryActive(e, now) {
				continue
			}
			if (cur != "") != spec.PerCurrency {
				return fmt.Errorf("%w: active ledger key %q (scope %q) is incompatible with currency mode (per_currency=%v) for service %q; drain or wait for 24h expiry before switching currency_limits mode",
					ErrIncompatibleLedgerUnit, k, scope, spec.PerCurrency, baseSvc)
			}
			if spec.EnforceAgentMode && (agentID != "") != spec.PerAgent {
				return fmt.Errorf("%w: active ledger key %q is incompatible with principal mode (per_agent=%v) for service %q; drain or wait for 24h expiry before switching between anonymous and multi-agent modes",
					ErrIncompatibleLedgerUnit, k, spec.PerAgent, baseSvc)
			}
			if !allowedScope {
				return fmt.Errorf("%w: active ledger key %q (scope %q) is not permitted by reloaded currency_limits for service %q",
					ErrIncompatibleLedgerUnit, k, scope, baseSvc)
			}
			if e.Unit != "" {
				if e.Unit != expectedUnit {
					return fmt.Errorf("%w: ledger key %q has active ledger entries recorded under %s, cannot load with %s",
						ErrIncompatibleLedgerUnit, k, e.Unit, expectedUnit)
				}
				continue
			}
			known := ""
			if legacyKnownUnits != nil {
				known = legacyKnownUnits[scope]
			}
			if known == "" || known != expectedUnit {
				return fmt.Errorf("%w: ledger key %q has active legacy (v0.1.x) ledger entries without a stored accounting unit; confirm your policy matches the historical unit and run once with --migrate-legacy-state-units (or wait for the 24h rolling window to expire)",
					ErrIncompatibleLedgerUnit, k)
			}
		}
	}

	reqKeys := make([]string, 0, len(reqs))
	for k := range reqs {
		reqKeys = append(reqKeys, k)
	}
	sort.Strings(reqKeys)
	for _, k := range reqKeys {
		baseSvc, agentID, _ := ParseLedgerKey(k)
		spec, enforced := specs[baseSvc]
		if !enforced || !spec.HasVelocity || !spec.EnforceAgentMode {
			continue
		}
		if (agentID != "") == spec.PerAgent {
			continue
		}
		for _, ts := range reqs[k] {
			if isWithinRollingWindow(ts, now, velocityWindow) {
				return fmt.Errorf("%w: active velocity window %q is incompatible with principal mode (per_agent=%v) for service %q; wait 1m for velocity window expiry before switching between anonymous and multi-agent modes",
					ErrIncompatibleLedgerUnit, k, spec.PerAgent, baseSvc)
			}
		}
	}
	return nil
}

// BindEnforcedSpecs atomically validates all active spend and velocity buckets
// against specs in a single sorted pass (O(K log K + E)) and pins those specs
// as authoritative inside StateStore so stale in-flight requests from prior
// snapshots cannot write conflicting modes, scopes, or units (V030-P0-01,
// V030-P1-02, V030-P2-10).
func (s *StateStore) BindEnforcedSpecs(specs map[string]ServiceLedgerSpec) error {
	return s.bindEnforcedSpecs(specs, true)
}

// BindEnforcedUnits atomically validates all active ledger entries against the
// enforced service accounting units (deriving currency-mode specs automatically)
// and pins them as authoritative inside StateStore.
func (s *StateStore) BindEnforcedUnits(units map[string]string) error {
	return s.bindEnforcedSpecs(deriveSpecsFromUnits(units), false)
}

func (s *StateStore) bindEnforcedSpecs(specs map[string]ServiceLedgerSpec, strictAuthoritative bool) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}
	if s.pendingMigration != nil {
		return fmt.Errorf("%w: pending legacy migration %s has not completed audit reconciliation",
			ErrIncompatibleLedgerUnit, s.pendingMigration.ID)
	}
	now := s.observeNowLocked()
	if err := validateSpecsAgainstStateLocked(s.spends, s.requests, specs, nil, now); err != nil {
		return err
	}
	// If the newly bound specs depend on expired entries having left the
	// rolling window, durably prune those expired entries BEFORE publishing
	// the new specs so a subsequent clock rewind or restart can never
	// resurrect incompatible historical entries (fixes V040-P2-02).
	if s.hasExpiredEntriesLocked(now) {
		prunedReqs, prunedSpends := s.pruneForCheckpointLocked(s.requests, s.spends, now)
		if s.path != "" || s.persistHook != nil {
			if s.walEpoch == math.MaxUint64 {
				return errors.New("policy: WAL epoch overflow during spec bind pruning")
			}
			if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, s.seq, now, prunedReqs, prunedSpends, s.pendingMigration); err != nil {
				return err
			}
			s.markPersistedTSLocked(now)
		}
		s.requests = prunedReqs
		s.spends = prunedSpends
	}
	nextSpecs := cloneServiceLedgerSpecs(specs)
	nextUnits := make(map[string]string)
	for _, spec := range nextSpecs {
		for scope, unit := range spec.ScopeUnits {
			nextUnits[scope] = unit
		}
	}
	s.activeSpecs = nextSpecs
	s.activeUnits = nextUnits
	if strictAuthoritative {
		s.specsBound = true
	}
	return nil
}

// MigrateLegacyUnits explicitly stamps the operator-attested accounting unit
// onto active untagged (v0.1.x) spend entries using derived specs.
func (s *StateStore) MigrateLegacyUnits(units map[string]string) (*PendingMigration, error) {
	return s.MigrateLegacyUnitsWithSpecs(deriveSpecsFromUnits(units))
}

// MigrateLegacyUnitsWithSpecs explicitly stamps operator-attested accounting
// units onto active untagged (v0.1.x) spend entries AFTER running a complete
// side-effect-free preflight against specs covering every active legacy entry,
// already-tagged entry, currency schema, and principal mode (V030-P1-04).
// If ANY service in the ledger is incompatible with specs, ZERO bytes are
// written to disk and the store remains untouched.
func (s *StateStore) MigrateLegacyUnitsWithSpecs(specs map[string]ServiceLedgerSpec) (*PendingMigration, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return nil, err
	}
	if s.pendingMigration != nil {
		return nil, fmt.Errorf("%w: pending legacy migration %s must complete audit reconciliation before starting another migration",
			ErrIncompatibleLedgerUnit, s.pendingMigration.ID)
	}

	units := make(map[string]string)
	for _, spec := range specs {
		for scope, u := range spec.ScopeUnits {
			units[scope] = u
		}
	}

	now := s.observeNowLocked()
	svcs := make([]string, 0, len(s.spends))
	for svc := range s.spends {
		svcs = append(svcs, svc)
	}
	sort.Strings(svcs)

	nextSpends := make(map[string][]spendEntry, len(s.spends))
	migratedServices := make(map[string]string)
	migrated := 0

	for _, svc := range svcs {
		entries := s.spends[svc]
		baseSvc, agentID, cur := ParseLedgerKey(svc)
		unitScope := FormatLedgerKey(baseSvc, "", cur)
		spec, hasSpec := specs[baseSvc]
		kept := make([]spendEntry, 0, len(entries))
		for _, e := range entries {
			if !isSpendEntryActive(e, now) {
				continue
			}
			if e.Unit == "" {
				if !hasSpec || !spec.HasDailyLimit {
					return nil, fmt.Errorf("%w: cannot migrate active legacy ledger entries for service %q without an enforced daily_limit policy declaring its accounting unit",
						ErrIncompatibleLedgerUnit, svc)
				}
				if (cur != "") != spec.PerCurrency {
					return nil, fmt.Errorf("%w: cannot migrate active legacy ledger key %q into incompatible currency mode (per_currency=%v) for service %q",
						ErrIncompatibleLedgerUnit, svc, spec.PerCurrency, baseSvc)
				}
				if spec.EnforceAgentMode && (agentID != "") != spec.PerAgent {
					return nil, fmt.Errorf("%w: cannot migrate active legacy ledger key %q into incompatible principal mode (per_agent=%v) for service %q; migrate in matching principal mode or wait for 24h expiry",
						ErrIncompatibleLedgerUnit, svc, spec.PerAgent, baseSvc)
				}
				targetUnit := units[unitScope]
				if targetUnit == "" {
					return nil, fmt.Errorf("%w: cannot migrate active legacy ledger entries for service %q without an enforced daily_limit policy declaring its accounting unit",
						ErrIncompatibleLedgerUnit, svc)
				}
				e.Unit = targetUnit
				migratedServices[svc] = targetUnit
				migrated++
			} else if targetUnit := units[unitScope]; targetUnit != "" && e.Unit != targetUnit {
				return nil, fmt.Errorf("%w: service %q already has tagged ledger entries under %s, cannot migrate to %s",
					ErrIncompatibleLedgerUnit, svc, e.Unit, targetUnit)
			}
			kept = append(kept, e)
		}
		if len(kept) > 0 {
			nextSpends[svc] = kept
		}
	}

	// Side-effect-free full preflight on candidate state BEFORE persisting any
	// migration or emitting any audit record (fixes V030-P1-04).
	if err := validateSpecsAgainstStateLocked(nextSpends, s.requests, specs, nil, now); err != nil {
		return nil, err
	}

	if migrated == 0 {
		return nil, nil
	}
	migID, err := newMigrationID()
	if err != nil {
		return nil, err
	}
	pm := &PendingMigration{
		ID:        migID,
		Migrated:  migrated,
		Services:  migratedServices,
		CreatedAt: now,
	}
	if s.walEpoch == math.MaxUint64 {
		return nil, errors.New("policy: WAL epoch overflow during legacy migration")
	}
	if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, s.seq, now, s.requests, nextSpends, pm); err != nil {
		return nil, err
	}
	s.markPersistedTSLocked(now)
	s.spends = nextSpends
	s.pendingMigration = pm
	return clonePendingMigration(pm), nil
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
	now := s.observeNowLocked()
	updated[idx].Status = nextStatus
	updated[idx].Timestamp = now
	switch nextStatus {
	case SpendDispatching:
		updated[idx].DispatchedAt = now
	case SpendCommitted:
		updated[idx].CommittedAt = now
	}

	nextSpends := cloneSpendsWith(s.spends, service, updated)
	outReqs, outSpends, err := s.persistMutationLocked(walRecord{
		Op:            walOpTransition,
		Service:       service,
		Timestamp:     now,
		ReservationID: reservationID,
		Status:        nextStatus,
	}, s.seq, now, s.requests, nextSpends, s.pendingMigration)
	if err != nil {
		return err
	}
	s.markPersistedTSLocked(now)
	s.requests = outReqs
	s.spends = outSpends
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

	now := s.observeNowLocked()
	nextSpends := cloneSpendsWith(s.spends, service, updated)
	outReqs, outSpends, err := s.persistMutationLocked(walRecord{
		Op:            walOpRelease,
		Service:       service,
		Timestamp:     now,
		ReservationID: reservationID,
	}, s.seq, now, s.requests, nextSpends, s.pendingMigration)
	if err != nil {
		return err
	}
	s.markPersistedTSLocked(now)
	s.requests = outReqs
	s.spends = outSpends
	return nil
}

// DailySpendSnapshot returns the current active cumulative spend for service
// (all in-window terminal entries plus any still-executable in-flight entries).
func (s *StateStore) DailySpendSnapshot(service string) int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.observeNowLocked()
	var sum int64
	for _, e := range s.spends[service] {
		if isSpendEntryActive(e, now) {
			next, ok := checkedAddInt64(sum, e.AmountMinor)
			if !ok {
				return math.MaxInt64
			}
			sum = next
		}
	}
	return sum
}

// ActiveSpendSnapshots returns a snapshot of active cumulative spend across
// every ledger key currently holding active entries (including per-agent and
// per-currency composite keys).
func (s *StateStore) ActiveSpendSnapshots() map[string]int64 {
	out := make(map[string]int64)
	if s == nil {
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.observeNowLocked()
	for key, entries := range s.spends {
		var sum int64
		for _, e := range entries {
			if isSpendEntryActive(e, now) {
				next, ok := checkedAddInt64(sum, e.AmountMinor)
				if !ok {
					sum = math.MaxInt64
					break
				}
				sum = next
			}
		}
		if sum > 0 {
			out[key] = sum
		}
	}
	return out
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

// observeNowLocked advances and returns the live monotonic observed clock
// max(wall, maxObservedTS, persistedLogicalTS) under s.mu so snapshots, limit
// checks, spec compatibility checks, bindings, writes, and clean closes never
// observe time moving backwards across wall-clock rewinds (fixes V040-P2-02).
func (s *StateStore) observeNowLocked() int64 {
	wall := s.now().UnixNano()
	if wall > s.maxObservedTS {
		s.maxObservedTS = wall
	}
	if s.persistedLogicalTS > s.maxObservedTS {
		s.maxObservedTS = s.persistedLogicalTS
	}
	return s.maxObservedTS
}

// markPersistedTSLocked records that ts has been durably committed to disk
// (via synced WAL append or atomic checkpoint rename).
func (s *StateStore) markPersistedTSLocked(ts int64) {
	if ts > s.persistedLogicalTS {
		s.persistedLogicalTS = ts
	}
	if ts > s.maxObservedTS {
		s.maxObservedTS = ts
	}
}

// hasExpiredEntriesLocked reports whether any currently held velocity or
// terminal spend record has left its rolling window at now (in-flight
// RESERVED/DISPATCHING spend entries are never considered expired).
func (s *StateStore) hasExpiredEntriesLocked(now int64) bool {
	for _, list := range s.requests {
		for _, ts := range list {
			if !isWithinRollingWindow(ts, now, velocityWindow) {
				return true
			}
		}
	}
	for _, entries := range s.spends {
		for _, e := range entries {
			if !isSpendEntryActive(e, now) {
				return true
			}
		}
	}
	return false
}

func (s *StateStore) persistSnapshotLocked(reqs map[string][]int64, spends map[string][]spendEntry, pm *PendingMigration) error {
	if s.walEpoch == math.MaxUint64 {
		return errors.New("policy: WAL epoch overflow during snapshot persist")
	}
	now := s.observeNowLocked()
	if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, s.seq, now, reqs, spends, pm); err != nil {
		return err
	}
	s.markPersistedTSLocked(now)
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

func parseTrailingSeq(id string) uint64 {
	if idx := strings.LastIndexByte(id, '-'); idx >= 0 && idx+1 < len(id) {
		if parsed, err := strconv.ParseUint(id[idx+1:], 10, 64); err == nil {
			return parsed
		}
	}
	return 0
}

func maxLoadedSpendSeq(minSeq uint64, spends map[string][]spendEntry) uint64 {
	maxSeq := minSeq
	var total uint64
	for _, entries := range spends {
		for _, e := range entries {
			total++
			if parsed := parseTrailingSeq(e.ID); parsed > maxSeq {
				maxSeq = parsed
			}
		}
	}
	if total > maxSeq {
		maxSeq = total
	}
	return maxSeq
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
