package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type spendEntry struct {
	ID          string `json:"id"`
	Timestamp   int64  `json:"ts"` // unix nano
	AmountMinor int64  `json:"amount_minor"`
}

type persistedState struct {
	Spends map[string][]spendEntry `json:"spends"`
}

// StateStore tracks rolling per-minute request counts and rolling 24h
// cumulative spend per service. Supports atomic reservation (to eliminate
// concurrent TOCTOU smurfing races) and optional JSON file persistence.
type StateStore struct {
	mu       sync.Mutex
	path     string
	now      func() time.Time
	requests map[string][]int64      // service -> unix nano timestamps (1m window)
	spends   map[string][]spendEntry // service -> spend reservations (24h window)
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
			if ps.Spends != nil {
				st.spends = ps.Spends
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("policy: read state file %s: %w", path, err)
		}
	}
	return st, nil
}

// CheckAndRecordVelocity enforces rolling 60-second request rate limit.
func (s *StateStore) CheckAndRecordVelocity(service string, maxPerMin int) bool {
	if s == nil || maxPerMin <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UnixNano()
	cutoff := now - int64(time.Minute)
	ts := s.requests[service]
	kept := ts[:0]
	for _, t := range ts {
		if t >= cutoff {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxPerMin {
		s.requests[service] = kept
		return false
	}
	kept = append(kept, now)
	s.requests[service] = kept
	return true
}

// ReserveDailySpend atomically checks rolling 24h cumulative spend against
// dailyLimit and reserves amountMinor. Returns a reservationID (which can be
// released if HITL rejects or upstream fails before dispatch).
func (s *StateStore) ReserveDailySpend(service string, amountMinor, dailyLimit int64) (string, int64, bool) {
	if s == nil || dailyLimit <= 0 || amountMinor <= 0 {
		return "", 0, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UnixNano()
	cutoff := now - int64(24*time.Hour)
	entries := s.spends[service]
	kept := entries[:0]
	var current int64
	for _, e := range entries {
		if e.Timestamp >= cutoff {
			kept = append(kept, e)
			current += e.AmountMinor
		}
	}
	if current+amountMinor > dailyLimit {
		s.spends[service] = kept
		return "", current, false
	}
	s.seq++
	resID := fmt.Sprintf("%s-%d-%d", service, now, s.seq)
	kept = append(kept, spendEntry{
		ID:          resID,
		Timestamp:   now,
		AmountMinor: amountMinor,
	})
	s.spends[service] = kept
	_ = s.persistLocked()
	return resID, current + amountMinor, true
}

// ReleaseSpend refunds a spend reservation if a request was denied in HITL or
// never reached the upstream.
func (s *StateStore) ReleaseSpend(service, reservationID string) {
	if s == nil || reservationID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.spends[service]
	for i, e := range entries {
		if e.ID == reservationID {
			s.spends[service] = append(entries[:i], entries[i+1:]...)
			_ = s.persistLocked()
			return
		}
	}
}

func (s *StateStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(persistedState{Spends: s.spends}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
