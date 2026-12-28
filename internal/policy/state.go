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
	SpendReserved    SpendStatus = "reserved"    // Pre-dispatch capacity lock; may be released if denied/aborted before send
	SpendDispatching SpendStatus = "dispatching" // Upstream send initiated; must NOT be blindly refunded
	SpendCommitted   SpendStatus = "committed"   // Upstream response received
	SpendUnknown     SpendStatus = "unknown"     // Post-send network/read error; retained conservatively in 24h cap
)

var (
	// ErrSpendCannotRelease is returned when attempting to refund a ledger entry
	// that has already entered dispatching/committed/unknown state.
	ErrSpendCannotRelease = errors.New("policy: spend entry can no longer be released after dispatch")
	// ErrAmountOverflow is returned when cumulative spend arithmetic overflows int64.
	ErrAmountOverflow = errors.New("policy: cumulative spend arithmetic overflow")
)

type spendEntry struct {
	ID           string      `json:"id"`
	RequestID    string      `json:"request_id,omitempty"`
	Status       SpendStatus `json:"status,omitempty"`
	Timestamp    int64       `json:"ts"` // legacy / effective timestamp (unix nano)
	ReservedAt   int64       `json:"reserved_at,omitempty"`
	DispatchedAt int64       `json:"dispatched_at,omitempty"`
	CommittedAt  int64       `json:"committed_at,omitempty"`
	AmountMinor  int64       `json:"amount_minor"`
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
// cumulative spend per service. All mutations persist durably (CreateTemp +
// Sync + Close + Rename) BEFORE publishing updated state in memory so memory
// and disk never diverge on I/O failure.
type StateStore struct {
	mu       sync.Mutex
	path     string
	now      func() time.Time
	requests map[string][]int64      // service -> unix nano timestamps (1m window)
	spends   map[string][]spendEntry // service -> spend entries (24h window)
	seq      uint64
}

// OpenState creates an in-memory or file-backed StateStore.
func OpenState(path string) (*StateStore, error) {
	st := &StateStore{
		path:     path,
		now:      time.Now,
		requests: make(map[string][]int64),
		spends:   make(map[string][]spendEntry),
	}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err == nil && len(raw) > 0 {
			var ps persistedState
			if uerr := json.Unmarshal(raw, &ps); uerr != nil {
				return nil, fmt.Errorf("policy: corrupt state file %s: %w", path, uerr)
			}
			if ps.Version != 0 && ps.Version != 1 && ps.Version != 2 {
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

			for svc, entries := range ps.Spends {
				var kept []spendEntry
				var sum int64
				for _, e := range entries {
					if e.AmountMinor < 0 {
						return nil, fmt.Errorf("policy: corrupt state file %s: negative spend %d for service %q", path, e.AmountMinor, svc)
					}
					if e.Status == "" {
						// Legacy v1 entries without status default conservatively to committed.
						e.Status = SpendCommitted
					}
					if e.ReservedAt == 0 && e.Timestamp > 0 {
						e.ReservedAt = e.Timestamp
					}
					if e.effectiveTimestamp() >= spendCutoff {
						var ok bool
						sum, ok = checkedAddInt64(sum, e.AmountMinor)
						if !ok {
							return nil, fmt.Errorf("policy: corrupt state file %s: cumulative spend overflow for service %q", path, svc)
						}
						kept = append(kept, e)
					}
				}
				if len(kept) > 0 {
					st.spends[svc] = kept
				}
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("policy: read state file %s: %w", path, err)
		}
	}
	return st, nil
}

// CheckAndRecordVelocity enforces rolling 60-second request rate limits and
// durably persists velocity timestamps before updating in-memory state.
func (s *StateStore) CheckAndRecordVelocity(service string, maxPerMin int) (bool, error) {
	if s == nil || maxPerMin <= 0 {
		return true, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UnixNano()
	cutoff := now - int64(time.Minute)
	existing := s.requests[service]
	kept := make([]int64, 0, len(existing)+1)
	for _, t := range existing {
		if t >= cutoff {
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

	now := s.now().UnixNano()
	cutoff := now - int64(24*time.Hour)
	existing := s.spends[service]
	kept := make([]spendEntry, 0, len(existing)+1)
	var current int64
	for _, e := range existing {
		if e.effectiveTimestamp() >= cutoff {
			var ok bool
			current, ok = checkedAddInt64(current, e.AmountMinor)
			if !ok {
				return "", current, false, ErrAmountOverflow
			}
			kept = append(kept, e)
		}
	}

	// Explicit daily_limit: 0 freezes all spend for the service (fail-closed).
	if dailyLimit == 0 {
		return "", current, false, nil
	}
	if amountMinor == 0 {
		return "", current, true, nil
	}

	nextTotal, ok := checkedAddInt64(current, amountMinor)
	if !ok {
		return "", current, false, ErrAmountOverflow
	}
	if nextTotal > dailyLimit {
		return "", current, false, nil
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
	})

	nextSpends := cloneSpendsWith(s.spends, service, kept)
	if err := s.persistSnapshotLocked(s.requests, nextSpends); err != nil {
		return "", current, false, err
	}
	s.seq = nextSeq
	s.spends = nextSpends
	return resID, nextTotal, true, nil
}

// MarkDispatched transitions a RESERVED entry to DISPATCHING before sending the
// upstream HTTP request so subsequent ambiguous network errors never refund it.
func (s *StateStore) MarkDispatched(service, reservationID string) error {
	return s.transitionSpend(service, reservationID, SpendDispatching)
}

// MarkCommitted transitions a RESERVED/DISPATCHING entry to COMMITTED once an
// upstream response is received.
func (s *StateStore) MarkCommitted(service, reservationID string) error {
	return s.transitionSpend(service, reservationID, SpendCommitted)
}

// MarkUnknown transitions a DISPATCHING entry to UNKNOWN when upstream delivery
// outcome is uncertain (e.g. EOF/timeout after send); the spend stays reserved.
func (s *StateStore) MarkUnknown(service, reservationID string) error {
	return s.transitionSpend(service, reservationID, SpendUnknown)
}

func (s *StateStore) transitionSpend(service, reservationID string, nextStatus SpendStatus) error {
	if s == nil || reservationID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.spends[service]
	idx := -1
	for i, e := range existing {
		if e.ID == reservationID {
			idx = i
			break
		}
	}
	if idx < 0 {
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
// upstream dispatch (e.g. HITL denial, missing secret, pre-connect SSRF block).
// Refuses to refund entries already in DISPATCHING/COMMITTED/UNKNOWN state.
func (s *StateStore) ReleaseSpend(service, reservationID string) error {
	if s == nil || reservationID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.spends[service]
	idx := -1
	for i, e := range existing {
		if e.ID == reservationID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	if existing[idx].Status != "" && existing[idx].Status != SpendReserved {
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

func (s *StateStore) persistSnapshotLocked(reqs map[string][]int64, spends map[string][]spendEntry) error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy: create state dir: %w", err)
	}
	data, err := json.MarshalIndent(persistedState{
		Version:  2,
		Requests: reqs,
		Spends:   spends,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("policy: marshal state: %w", err)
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
	// Best-effort directory fsync for crash durability on POSIX filesystems.
	if df, derr := os.Open(dir); derr == nil {
		_ = df.Sync()
		_ = df.Close()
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
