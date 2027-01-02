package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
)

const (
	defaultWALCompactMaxOps   = 512
	defaultWALCompactMaxBytes = 256 * 1024 // 256 KiB
)

type walOp string

const (
	walOpVelocity   walOp = "vel"
	walOpReserve    walOp = "reserve"
	walOpTransition walOp = "transition"
	walOpRelease    walOp = "release"
)

// walRecord is a single CRC32-verified append-only mutation record in
// <statePath>.wal. Every record carries the active checkpoint epoch and a
// strictly increasing sequence number (LSN) so torn writes, bit-flips,
// out-of-order replays, and stale pre-compaction WAL files are unambiguously
// detected on startup.
type walRecord struct {
	Version       int         `json:"v"`
	Epoch         uint64      `json:"epoch"`
	Seq           uint64      `json:"seq"`
	Op            walOp       `json:"op"`
	Service       string      `json:"svc"`
	Timestamp     int64       `json:"ts,omitempty"`
	Entry         *spendEntry `json:"entry,omitempty"`
	ReservationID string      `json:"res_id,omitempty"`
	Status        SpendStatus `json:"status,omitempty"`
	CRC32         string      `json:"crc32"`
}

// WALStats exposes point-in-time WAL and compaction telemetry for diagnostics
// and tests.
type WALStats struct {
	Epoch           uint64
	Seq             uint64
	PendingOps      int
	PendingBytes    int64
	Compactions     uint64
	CompactMaxOps   int
	CompactMaxBytes int64
}

func (s *StateStore) walPath() string {
	if s.path == "" {
		return ""
	}
	return s.path + ".wal"
}

func computeWALCRC32(rec walRecord) (string, error) {
	rec.CRC32 = ""
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08x", crc32.ChecksumIEEE(raw)), nil
}

func encodeWALRecord(rec walRecord) ([]byte, error) {
	rec.Version = 1
	crc, err := computeWALCRC32(rec)
	if err != nil {
		return nil, fmt.Errorf("policy: compute WAL crc32: %w", err)
	}
	rec.CRC32 = crc
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("policy: marshal WAL record: %w", err)
	}
	return append(raw, '\n'), nil
}

func decodeAndVerifyWALLine(line []byte) (walRecord, error) {
	var rec walRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return walRecord{}, fmt.Errorf("invalid WAL JSON: %w", err)
	}
	if rec.Version != 1 {
		return walRecord{}, fmt.Errorf("unsupported WAL record version %d", rec.Version)
	}
	if len(rec.CRC32) != 8 {
		return walRecord{}, errors.New("missing or malformed WAL crc32")
	}
	expectedCRC, err := computeWALCRC32(rec)
	if err != nil {
		return walRecord{}, err
	}
	if rec.CRC32 != expectedCRC {
		return walRecord{}, fmt.Errorf("WAL crc32 mismatch: got %s want %s", rec.CRC32, expectedCRC)
	}
	return rec, nil
}

// replayWALFile strictly validates and replays <statePath>.wal on startup.
// Any corrupt JSON, missing trailing newline, CRC32 mismatch, future epoch,
// non-monotonic LSN, or invalid state mutation fails closed.
//
// If a crash happened right after atomic checkpoint Rename(epoch=E+1) and
// before removing the old WAL (epoch=E), replayWALFile detects the valid
// strictly-older epoch, skips replay, and removes the obsolete WAL cleanly.
func replayWALFile(walPath string, hasCheckpoint bool, checkpointEpoch, checkpointSeq uint64, reqs map[string][]int64, spends map[string][]spendEntry) (replayedOps int, lastSeq uint64, walBytes int64, err error) {
	raw, err := os.ReadFile(walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, checkpointSeq, 0, nil
		}
		return 0, checkpointSeq, 0, fmt.Errorf("policy: read WAL %s: %w", walPath, err)
	}
	if len(raw) == 0 {
		return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt empty (0-byte) WAL file %s", walPath)
	}
	if raw[len(raw)-1] != '\n' {
		return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s: missing trailing newline (truncated write)", walPath)
	}

	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	prevSeq := checkpointSeq
	var firstEpoch uint64
	superseded := false

	for i, line := range lines {
		if len(line) == 0 {
			return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s line %d: empty line", walPath, i+1)
		}
		rec, derr := decodeAndVerifyWALLine(line)
		if derr != nil {
			return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s line %d: %w", walPath, i+1, derr)
		}
		if i == 0 {
			firstEpoch = rec.Epoch
			if rec.Epoch > checkpointEpoch {
				return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s: WAL epoch %d exceeds checkpoint epoch %d", walPath, rec.Epoch, checkpointEpoch)
			}
			if rec.Epoch < checkpointEpoch {
				if !hasCheckpoint {
					return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s: older epoch %d without checkpoint", walPath, rec.Epoch)
				}
				superseded = true
			}
		} else if rec.Epoch != firstEpoch {
			return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s line %d: mixed epoch %d (expected %d)", walPath, i+1, rec.Epoch, firstEpoch)
		}
		if superseded {
			if rec.Seq > checkpointSeq {
				return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt superseded WAL %s line %d: seq %d exceeds checkpoint seq %d", walPath, i+1, rec.Seq, checkpointSeq)
			}
			continue
		}
		if rec.Seq <= prevSeq {
			return 0, checkpointSeq, 0, fmt.Errorf("policy: corrupt WAL %s line %d: non-monotonic seq %d (prev %d)", walPath, i+1, rec.Seq, prevSeq)
		}
		if err := applyWALRecordLocked(rec, reqs, spends); err != nil {
			return 0, checkpointSeq, 0, fmt.Errorf("policy: replay WAL %s line %d: %w", walPath, i+1, err)
		}
		prevSeq = rec.Seq
		replayedOps++
	}
	if superseded {
		// All lines verified as strictly-older epoch <= checkpointSeq (crash
		// between checkpoint Rename and WAL unlink): remove superseded WAL.
		if rerr := os.Remove(walPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return 0, checkpointSeq, 0, fmt.Errorf("policy: remove superseded WAL %s: %w", walPath, rerr)
		}
		if serr := syncDirectory(filepath.Dir(walPath)); serr != nil {
			return 0, checkpointSeq, 0, serr
		}
		return 0, checkpointSeq, 0, nil
	}
	return replayedOps, prevSeq, int64(len(raw)), nil
}

func applyWALRecordLocked(rec walRecord, reqs map[string][]int64, spends map[string][]spendEntry) error {
	if rec.Service == "" {
		return errors.New("WAL record missing service key")
	}
	switch rec.Op {
	case walOpVelocity:
		if rec.Timestamp <= 0 {
			return errors.New("WAL velocity record missing positive timestamp")
		}
		reqs[rec.Service] = append(reqs[rec.Service], rec.Timestamp)
		return nil

	case walOpReserve:
		if rec.Entry == nil || rec.Entry.ID == "" {
			return errors.New("WAL reserve record missing spend entry")
		}
		if rec.Entry.AmountMinor < 0 {
			return fmt.Errorf("WAL reserve record has negative amount %d", rec.Entry.AmountMinor)
		}
		if rec.Entry.Status != SpendReserved {
			return fmt.Errorf("WAL reserve record has invalid status %q", rec.Entry.Status)
		}
		if rec.Entry.ReservedAt <= 0 && rec.Entry.Timestamp <= 0 {
			return errors.New("WAL reserve record missing positive timestamp")
		}
		for _, existing := range spends[rec.Service] {
			if existing.ID == rec.Entry.ID {
				return fmt.Errorf("WAL reserve record duplicates reservation id %q", rec.Entry.ID)
			}
		}
		spends[rec.Service] = append(spends[rec.Service], *rec.Entry)
		return nil

	case walOpTransition:
		if rec.ReservationID == "" {
			return errors.New("WAL transition record missing reservation id")
		}
		if rec.Status != SpendDispatching && rec.Status != SpendCommitted && rec.Status != SpendUnknown {
			return fmt.Errorf("WAL transition record has invalid target status %q", rec.Status)
		}
		if rec.Timestamp <= 0 {
			return errors.New("WAL transition record missing positive timestamp")
		}
		entries := spends[rec.Service]
		idx := -1
		for i := range entries {
			if entries[i].ID == rec.ReservationID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("WAL transition targets unknown reservation %q", rec.ReservationID)
		}
		if !isValidSpendTransition(entries[idx].Status, rec.Status) {
			return fmt.Errorf("WAL invalid spend transition %s -> %s for %q", entries[idx].Status, rec.Status, rec.ReservationID)
		}
		entries[idx].Status = rec.Status
		entries[idx].Timestamp = rec.Timestamp
		switch rec.Status {
		case SpendDispatching:
			entries[idx].DispatchedAt = rec.Timestamp
		case SpendCommitted:
			entries[idx].CommittedAt = rec.Timestamp
		}
		spends[rec.Service] = entries
		return nil

	case walOpRelease:
		if rec.ReservationID == "" {
			return errors.New("WAL release record missing reservation id")
		}
		entries := spends[rec.Service]
		idx := -1
		for i := range entries {
			if entries[i].ID == rec.ReservationID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("WAL release targets unknown reservation %q", rec.ReservationID)
		}
		if entries[idx].Status != SpendReserved {
			return fmt.Errorf("WAL release targets non-reserved entry %q (status=%s)", rec.ReservationID, entries[idx].Status)
		}
		updated := make([]spendEntry, 0, len(entries)-1)
		updated = append(updated, entries[:idx]...)
		updated = append(updated, entries[idx+1:]...)
		if len(updated) == 0 {
			delete(spends, rec.Service)
		} else {
			spends[rec.Service] = updated
		}
		return nil

	default:
		return fmt.Errorf("unsupported WAL op %q", rec.Op)
	}
}

// SetCompactionThresholds configures automatic WAL compaction thresholds.
// Values <= 0 reset to defaults (512 ops, 256 KiB). Setting maxOps=1 forces
// atomic checkpoint compaction on every mutation.
func (s *StateStore) SetCompactionThresholds(maxOps int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxOps <= 0 {
		maxOps = defaultWALCompactMaxOps
	}
	if maxBytes <= 0 {
		maxBytes = defaultWALCompactMaxBytes
	}
	s.compactMaxOps = maxOps
	s.compactMaxBytes = maxBytes
}

// WALStats returns current WAL sequence, epoch, pending operations/bytes, and
// compaction count.
func (s *StateStore) WALStats() WALStats {
	if s == nil {
		return WALStats{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return WALStats{
		Epoch:           s.walEpoch,
		Seq:             s.walSeq,
		PendingOps:      s.walOps,
		PendingBytes:    s.walBytes,
		Compactions:     s.compactions,
		CompactMaxOps:   s.compactMaxOps,
		CompactMaxBytes: s.compactMaxBytes,
	}
}

// Compact atomically checkpoints the current live rolling-window state into
// <statePath> (bumping wal_epoch) and removes the superseded <statePath>.wal.
func (s *StateStore) Compact() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWritableLocked(); err != nil {
		return err
	}
	if s.path == "" && s.persistHook == nil {
		return nil
	}
	prunedReqs, prunedSpends := s.pruneForCheckpointLocked(s.requests, s.spends, s.now().UnixNano())
	if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, prunedReqs, prunedSpends, s.pendingMigration); err != nil {
		return err
	}
	s.requests = prunedReqs
	s.spends = prunedSpends
	return nil
}

func (s *StateStore) pruneForCheckpointLocked(reqs map[string][]int64, spends map[string][]spendEntry, now int64) (map[string][]int64, map[string][]spendEntry) {
	nextReqs := make(map[string][]int64, len(reqs))
	for svc, list := range reqs {
		var kept []int64
		for _, ts := range list {
			if isWithinRollingWindow(ts, now, velocityWindow) {
				kept = append(kept, ts)
			}
		}
		if len(kept) > 0 {
			nextReqs[svc] = kept
		}
	}
	nextSpends := make(map[string][]spendEntry, len(spends))
	for svc, entries := range spends {
		var kept []spendEntry
		for _, e := range entries {
			inWindow := isWithinRollingWindow(e.effectiveTimestamp(), now, dailySpendWindow)
			inFlight := e.Status == SpendReserved || e.Status == SpendDispatching
			if inWindow || inFlight {
				kept = append(kept, e)
			}
		}
		if len(kept) > 0 {
			nextSpends[svc] = kept
		}
	}
	return nextReqs, nextSpends
}

// persistMutationLocked durably persists one steady-state mutation either by
// O(1) WAL append+fsync or, when compaction thresholds are reached, via a
// single atomic checkpoint compaction (never double-syncing and never leaving
// half-applied state on error). Returns the committed in-memory maps (pruned
// identically to the checkpoint when compaction ran).
func (s *StateStore) persistMutationLocked(rec walRecord, nextReqs map[string][]int64, nextSpends map[string][]spendEntry, nextPM *PendingMigration) (map[string][]int64, map[string][]spendEntry, error) {
	nextSeq := s.walSeq + 1
	if s.path == "" && s.persistHook == nil {
		s.walSeq = nextSeq
		return nextReqs, nextSpends, nil
	}

	rec.Epoch = s.walEpoch
	rec.Seq = nextSeq
	line, err := encodeWALRecord(rec)
	if err != nil {
		if s.brokenErr == nil {
			s.brokenErr = err
		}
		return nil, nil, err
	}

	maxOps := s.compactMaxOps
	if maxOps <= 0 {
		maxOps = defaultWALCompactMaxOps
	}
	maxBytes := s.compactMaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultWALCompactMaxBytes
	}

	if s.walOps+1 >= maxOps || s.walBytes+int64(len(line)) >= maxBytes {
		prunedReqs, prunedSpends := s.pruneForCheckpointLocked(nextReqs, nextSpends, s.now().UnixNano())
		if err := s.writeCheckpointLocked(s.walEpoch+1, nextSeq, prunedReqs, prunedSpends, nextPM); err != nil {
			return nil, nil, err
		}
		return prunedReqs, prunedSpends, nil
	}

	if err := s.appendWALLocked(line, nextSeq); err != nil {
		return nil, nil, err
	}
	return nextReqs, nextSpends, nil
}

func (s *StateStore) appendWALLocked(line []byte, nextSeq uint64) (err error) {
	defer func() {
		if err != nil && s.brokenErr == nil {
			s.brokenErr = err
		}
	}()

	wp := s.walPath()
	if s.persistHook != nil {
		if err := s.persistHook(wp, line); err != nil {
			return err
		}
		if s.path == "" {
			s.walSeq = nextSeq
			s.walOps++
			s.walBytes += int64(len(line))
			return nil
		}
	}

	if s.walFile != nil && s.walOpenedPath != wp {
		_ = s.walFile.Close()
		s.walFile = nil
		s.walOpenedPath = ""
	}
	if s.walFile == nil {
		dir := filepath.Dir(s.path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("policy: create state dir for WAL: %w", err)
		}
		_, statErr := os.Stat(wp)
		if errors.Is(statErr, os.ErrNotExist) {
			// Atomically create the initial WAL file via temp+sync+close+rename
			// so a crash can never leave a 0-byte WAL file on disk.
			tmpFile, cerr := os.CreateTemp(dir, ".wirefuse-wal-*.tmp")
			if cerr != nil {
				return fmt.Errorf("policy: create temp WAL file: %w", cerr)
			}
			tmpPath := tmpFile.Name()
			cleanupTmp := func() {
				_ = tmpFile.Close()
				_ = os.Remove(tmpPath)
			}
			if cerr := tmpFile.Chmod(0o600); cerr != nil {
				cleanupTmp()
				return fmt.Errorf("policy: chmod temp WAL file: %w", cerr)
			}
			n, werr := tmpFile.Write(line)
			if werr != nil {
				cleanupTmp()
				return fmt.Errorf("policy: write temp WAL file: %w", werr)
			}
			if n != len(line) {
				cleanupTmp()
				return fmt.Errorf("policy: short temp WAL write (%d/%d bytes)", n, len(line))
			}
			if serr := tmpFile.Sync(); serr != nil {
				cleanupTmp()
				return fmt.Errorf("policy: sync temp WAL file: %w", serr)
			}
			if cerr := tmpFile.Close(); cerr != nil {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("policy: close temp WAL file: %w", cerr)
			}
			if rerr := os.Rename(tmpPath, wp); rerr != nil {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("policy: rename WAL file %s: %w", wp, rerr)
			}
			if serr := syncDirectory(dir); serr != nil {
				return serr
			}
			s.walSeq = nextSeq
			s.walOps++
			s.walBytes += int64(len(line))
			return nil
		}
		if statErr != nil {
			return fmt.Errorf("policy: stat WAL %s: %w", wp, statErr)
		}
		f, oerr := os.OpenFile(wp, os.O_WRONLY|os.O_APPEND, 0o600)
		if oerr != nil {
			return fmt.Errorf("policy: open WAL %s: %w", wp, oerr)
		}
		if cerr := f.Chmod(0o600); cerr != nil {
			_ = f.Close()
			return fmt.Errorf("policy: chmod WAL %s: %w", wp, cerr)
		}
		s.walFile = f
		s.walOpenedPath = wp
	}

	n, werr := s.walFile.Write(line)
	if werr != nil {
		return fmt.Errorf("policy: append WAL %s: %w", wp, werr)
	}
	if n != len(line) {
		return fmt.Errorf("policy: short WAL write (%d/%d bytes) to %s", n, len(line), wp)
	}
	if serr := s.walFile.Sync(); serr != nil {
		return fmt.Errorf("policy: sync WAL %s: %w", wp, serr)
	}

	s.walSeq = nextSeq
	s.walOps++
	s.walBytes += int64(len(line))
	return nil
}

// writeCheckpointLocked atomically writes a compacted snapshot to <statePath>
// with the specified epoch/seq, then closes and removes any superseded WAL file.
func (s *StateStore) writeCheckpointLocked(nextEpoch, nextSeq uint64, reqs map[string][]int64, spends map[string][]spendEntry, pm *PendingMigration) (err error) {
	if s.path == "" && s.persistHook == nil {
		s.walEpoch = nextEpoch
		s.walSeq = nextSeq
		s.walOps = 0
		s.walBytes = 0
		s.compactions++
		return nil
	}
	defer func() {
		if err != nil && s.brokenErr == nil {
			s.brokenErr = err
		}
	}()

	data, err := json.MarshalIndent(persistedState{
		Version:          2,
		WALEpoch:         nextEpoch,
		WALSeq:           nextSeq,
		Requests:         reqs,
		Spends:           spends,
		PendingMigration: pm,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("policy: marshal state checkpoint: %w", err)
	}
	if s.persistHook != nil {
		if err := s.persistHook(s.path, data); err != nil {
			return err
		}
		if s.path == "" {
			s.walEpoch = nextEpoch
			s.walSeq = nextSeq
			s.walOps = 0
			s.walBytes = 0
			s.compactions++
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

	// Close WAL handle BEFORE unlinking (required on Windows, clean on Unix).
	if s.walFile != nil {
		if cerr := s.walFile.Close(); cerr != nil {
			s.walFile = nil
			s.walOpenedPath = ""
			return fmt.Errorf("policy: close compacted WAL: %w", cerr)
		}
		s.walFile = nil
		s.walOpenedPath = ""
	}
	wp := s.walPath()
	if rerr := os.Remove(wp); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return fmt.Errorf("policy: remove compacted WAL %s: %w", wp, rerr)
	}
	if err := syncDirectory(dir); err != nil {
		return err
	}

	s.walEpoch = nextEpoch
	s.walSeq = nextSeq
	s.walOps = 0
	s.walBytes = 0
	s.compactions++
	return nil
}
