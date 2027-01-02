package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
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

// statByOpenHandle opens path read-only and calls File.Stat() on the live OS
// handle so Windows eagerly populates volume/file-index identity (avoiding
// Go's lazy path-based SameFile lookup on os.Stat results) while Unix obtains
// exact dev/ino atomically from the opened descriptor.
func statByOpenHandle(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, serr := f.Stat()
	_ = f.Close()
	if serr != nil {
		return nil, serr
	}
	return fi, nil
}

// replayWALFile strictly validates and replays <statePath>.wal on startup.
// Any corrupt JSON, missing trailing newline, CRC32 mismatch, future epoch,
// sequence gap or out-of-order LSN, duplicate reservation, or invalid state
// mutation fails closed while leaving the WAL file untouched on disk.
//
// If a crash happened right after atomic checkpoint Rename(epoch=E+1) and
// before removing the old WAL (epoch=E), replayWALFile verifies EVERY line in
// that strictly-older WAL (valid CRC32, uniform epoch < checkpointEpoch,
// positive contiguous seqs <= checkpointSeq) before unlinking it cleanly.
func replayWALFile(walPath string, hasCheckpoint bool, checkpointEpoch, checkpointSeq uint64, reqs map[string][]int64, spends map[string][]spendEntry) (replayedOps int, lastSeq uint64, maxSpendSeq uint64, maxTS int64, walBytes int64, walInfo os.FileInfo, err error) {
	f, oerr := os.Open(walPath)
	if oerr != nil {
		if errors.Is(oerr, os.ErrNotExist) {
			return 0, checkpointSeq, 0, 0, 0, nil, nil
		}
		return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: open WAL %s: %w", walPath, oerr)
	}
	fi, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: stat WAL %s: %w", walPath, serr)
	}
	if fi.IsDir() {
		_ = f.Close()
		return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: WAL path %s is a directory", walPath)
	}
	raw, rerr := io.ReadAll(f)
	_ = f.Close()
	if rerr != nil {
		return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: read WAL %s: %w", walPath, rerr)
	}
	if len(raw) == 0 {
		return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt empty (0-byte) WAL file %s", walPath)
	}
	if raw[len(raw)-1] != '\n' {
		return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s: missing trailing newline (truncated write)", walPath)
	}

	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	prevSeq := checkpointSeq
	var firstEpoch uint64
	var supersededPrevSeq uint64
	superseded := false

	for i, line := range lines {
		if len(line) == 0 {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s line %d: empty line", walPath, i+1)
		}
		rec, derr := decodeAndVerifyWALLine(line)
		if derr != nil {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s line %d: %w", walPath, i+1, derr)
		}
		if i == 0 {
			firstEpoch = rec.Epoch
			if rec.Epoch > checkpointEpoch {
				return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s: WAL epoch %d exceeds checkpoint epoch %d", walPath, rec.Epoch, checkpointEpoch)
			}
			if rec.Epoch < checkpointEpoch {
				if !hasCheckpoint {
					return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s: older epoch %d without checkpoint", walPath, rec.Epoch)
				}
				superseded = true
			}
		} else if rec.Epoch != firstEpoch {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s line %d: mixed epoch %d (expected %d)", walPath, i+1, rec.Epoch, firstEpoch)
		}
		if superseded {
			// Every line of a superseded older-epoch WAL must have a positive,
			// strictly contiguous sequence number that never exceeds checkpointSeq
			// (fixes V040-P2-01).
			if rec.Seq == 0 {
				return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt superseded WAL %s line %d: non-positive seq %d", walPath, i+1, rec.Seq)
			}
			if i > 0 {
				if supersededPrevSeq == math.MaxUint64 {
					return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt superseded WAL %s line %d: seq overflow", walPath, i+1)
				}
				if rec.Seq != supersededPrevSeq+1 {
					return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt superseded WAL %s line %d: sequence gap or out-of-order seq %d (expected %d)", walPath, i+1, rec.Seq, supersededPrevSeq+1)
				}
			}
			if rec.Seq > checkpointSeq {
				return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt superseded WAL %s line %d: seq %d exceeds checkpoint seq %d", walPath, i+1, rec.Seq, checkpointSeq)
			}
			supersededPrevSeq = rec.Seq
			continue
		}
		if prevSeq == math.MaxUint64 {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s line %d: sequence overflow", walPath, i+1)
		}
		expectedSeq := prevSeq + 1
		if rec.Seq != expectedSeq {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: corrupt WAL %s line %d: sequence gap or out-of-order seq %d (expected %d)", walPath, i+1, rec.Seq, expectedSeq)
		}
		if rec.Timestamp > maxTS {
			maxTS = rec.Timestamp
		}
		if rec.Op == walOpReserve && rec.Entry != nil {
			if parsed := parseTrailingSeq(rec.Entry.ID); parsed > maxSpendSeq {
				maxSpendSeq = parsed
			}
			if ts := rec.Entry.effectiveTimestamp(); ts > maxTS {
				maxTS = ts
			}
		}
		if err := applyWALRecordLocked(rec, reqs, spends); err != nil {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: replay WAL %s line %d: %w", walPath, i+1, err)
		}
		prevSeq = rec.Seq
		replayedOps++
	}
	if superseded {
		// All lines verified as strictly-older uniform epoch with positive
		// contiguous seqs <= checkpointSeq (crash between checkpoint Rename and
		// WAL unlink): remove superseded WAL cleanly.
		if rerr := os.Remove(walPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return 0, checkpointSeq, 0, 0, 0, nil, fmt.Errorf("policy: remove superseded WAL %s: %w", walPath, rerr)
		}
		if serr := syncDirectory(filepath.Dir(walPath)); serr != nil {
			return 0, checkpointSeq, 0, 0, 0, nil, serr
		}
		return 0, checkpointSeq, 0, 0, 0, nil, nil
	}
	return replayedOps, prevSeq, maxSpendSeq, maxTS, int64(len(raw)), fi, nil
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
		// Mirror online per-bucket rolling pruning at the operation's own
		// timestamp so clock rewinds produce identical state between pure WAL
		// replay and compacted checkpoints (fixes V040-P2-02).
		pruned := pruneVelocityBucket(reqs[rec.Service], rec.Timestamp)
		reqs[rec.Service] = append(pruned, rec.Timestamp)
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
		opNow := rec.Timestamp
		if opNow <= 0 {
			opNow = rec.Entry.effectiveTimestamp()
		}
		pruned := pruneSpendBucket(spends[rec.Service], opNow)
		spends[rec.Service] = append(pruned, *rec.Entry)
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
	if s.walEpoch == math.MaxUint64 {
		err := errors.New("policy: WAL epoch overflow during compaction")
		if s.brokenErr == nil {
			s.brokenErr = err
		}
		return err
	}
	now := s.observeNowLocked()
	prunedReqs, prunedSpends := s.pruneForCheckpointLocked(s.requests, s.spends, now)
	if err := s.writeCheckpointLocked(s.walEpoch+1, s.walSeq, s.seq, now, prunedReqs, prunedSpends, s.pendingMigration); err != nil {
		return err
	}
	s.markPersistedTSLocked(now)
	s.requests = prunedReqs
	s.spends = prunedSpends
	return nil
}

// verifyActiveWALLocked is the shared lock-held WAL integrity gate called
// before appends, before checkpoint compaction, and before removing an
// obsolete WAL (fixes V040-P1-01 across append, auto-compact, Compact, and Close).
func (s *StateStore) verifyActiveWALLocked() (os.FileInfo, error) {
	if s.path == "" {
		return nil, nil
	}
	wp := s.walPath()
	if s.walOps == 0 {
		if s.walFile != nil {
			return nil, fmt.Errorf("policy: unexpected open WAL handle for %s while walOps=0 (fail-closed)", wp)
		}
		if _, statErr := os.Stat(wp); statErr == nil {
			return nil, fmt.Errorf("policy: unexpected existing WAL file %s while walOps=0 (fail-closed)", wp)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("policy: stat WAL %s: %w", wp, statErr)
		}
		return nil, nil
	}

	pathInfo, statErr := statByOpenHandle(wp)
	if statErr != nil {
		return nil, fmt.Errorf("policy: active WAL %s missing or inaccessible (walOps=%d, fail-closed): %w", wp, s.walOps, statErr)
	}
	if pathInfo.IsDir() {
		return nil, fmt.Errorf("policy: active WAL path %s is a directory", wp)
	}
	if pathInfo.Size() != s.walBytes {
		return nil, fmt.Errorf("policy: active WAL %s size mismatch (got %d want %d)", wp, pathInfo.Size(), s.walBytes)
	}
	if s.walFileInfo == nil {
		return nil, fmt.Errorf("policy: active WAL %s missing cached file identity (walOps=%d, fail-closed)", wp, s.walOps)
	}
	if !os.SameFile(s.walFileInfo, pathInfo) {
		return nil, fmt.Errorf("policy: active WAL %s was replaced or rotated externally (inode/file identity changed)", wp)
	}
	if s.walFile != nil {
		if s.walOpenedPath != wp {
			return nil, fmt.Errorf("policy: active WAL path changed from %q to %q", s.walOpenedPath, wp)
		}
		fdInfo, ferr := s.walFile.Stat()
		if ferr != nil {
			return nil, fmt.Errorf("policy: stat open WAL descriptor %s: %w", wp, ferr)
		}
		if !os.SameFile(fdInfo, pathInfo) {
			return nil, fmt.Errorf("policy: active WAL %s was rotated or unlinked externally (open fd no longer matches path)", wp)
		}
		if fdInfo.Size() != s.walBytes {
			return nil, fmt.Errorf("policy: open WAL descriptor %s size mismatch (got %d want %d)", wp, fdInfo.Size(), s.walBytes)
		}
	}
	return pathInfo, nil
}

func (s *StateStore) pruneForCheckpointLocked(reqs map[string][]int64, spends map[string][]spendEntry, now int64) (map[string][]int64, map[string][]spendEntry) {
	nextReqs := make(map[string][]int64, len(reqs))
	for svc, list := range reqs {
		kept := pruneVelocityBucket(list, now)
		if len(kept) > 0 {
			nextReqs[svc] = kept
		}
	}
	nextSpends := make(map[string][]spendEntry, len(spends))
	for svc, entries := range spends {
		kept := pruneSpendBucket(entries, now)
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
func (s *StateStore) persistMutationLocked(rec walRecord, nextSpendSeq uint64, opNow int64, nextReqs map[string][]int64, nextSpends map[string][]spendEntry, nextPM *PendingMigration) (map[string][]int64, map[string][]spendEntry, error) {
	if s.walSeq == math.MaxUint64 {
		err := errors.New("policy: WAL sequence overflow")
		if s.brokenErr == nil {
			s.brokenErr = err
		}
		return nil, nil, err
	}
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
		if s.walEpoch == math.MaxUint64 {
			err := errors.New("policy: WAL epoch overflow during auto-compaction")
			if s.brokenErr == nil {
				s.brokenErr = err
			}
			return nil, nil, err
		}
		prunedReqs, prunedSpends := s.pruneForCheckpointLocked(nextReqs, nextSpends, opNow)
		if err := s.writeCheckpointLocked(s.walEpoch+1, nextSeq, nextSpendSeq, opNow, prunedReqs, prunedSpends, nextPM); err != nil {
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

	pathInfo, verr := s.verifyActiveWALLocked()
	if verr != nil {
		return verr
	}

	// Case A: Starting a fresh WAL after startup or compaction (walOps == 0).
	// Create atomically via temp+sync+stat+close+rename so a crash can never
	// leave a 0-byte WAL file behind and Windows captures handle-backed file ID.
	if s.walOps == 0 {
		dir := filepath.Dir(s.path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("policy: create state dir for WAL: %w", err)
		}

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
		tmpInfo, serr := tmpFile.Stat()
		if serr != nil {
			cleanupTmp()
			return fmt.Errorf("policy: stat temp WAL file: %w", serr)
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
		createdInfo, serr := statByOpenHandle(wp)
		if serr != nil {
			return fmt.Errorf("policy: verify created WAL %s: %w", wp, serr)
		}
		if !os.SameFile(tmpInfo, createdInfo) || createdInfo.Size() != int64(len(line)) {
			return fmt.Errorf("policy: created WAL %s identity or size mismatch (got %d want %d)", wp, createdInfo.Size(), len(line))
		}
		s.walSeq = nextSeq
		s.walOps = 1
		s.walBytes = int64(len(line))
		s.walFileInfo = createdInfo
		return nil
	}

	// Case B: Appending to an already-active WAL (walOps > 0).
	if s.walFile == nil {
		f, oerr := os.OpenFile(wp, os.O_WRONLY|os.O_APPEND, 0o600)
		if oerr != nil {
			return fmt.Errorf("policy: open active WAL %s: %w", wp, oerr)
		}
		fdInfo, ferr := f.Stat()
		if ferr != nil {
			_ = f.Close()
			return fmt.Errorf("policy: stat reopened WAL %s: %w", wp, ferr)
		}
		if !os.SameFile(fdInfo, pathInfo) || fdInfo.Size() != s.walBytes {
			_ = f.Close()
			return fmt.Errorf("policy: active WAL %s changed concurrently during open", wp)
		}
		if cerr := f.Chmod(0o600); cerr != nil {
			_ = f.Close()
			return fmt.Errorf("policy: chmod WAL %s: %w", wp, cerr)
		}
		s.walFile = f
		s.walOpenedPath = wp
		s.walFileInfo = fdInfo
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

	expectedBytes := s.walBytes + int64(len(line))
	fdAfter, ferr := s.walFile.Stat()
	if ferr != nil {
		return fmt.Errorf("policy: post-sync stat WAL descriptor %s: %w", wp, ferr)
	}
	pathAfter, perr := statByOpenHandle(wp)
	if perr != nil {
		return fmt.Errorf("policy: post-sync stat WAL path %s: %w", wp, perr)
	}
	if !os.SameFile(fdAfter, pathAfter) || fdAfter.Size() != expectedBytes || pathAfter.Size() != expectedBytes {
		return fmt.Errorf("policy: active WAL %s mutated or rotated externally during sync (fd=%d path=%d want=%d)", wp, fdAfter.Size(), pathAfter.Size(), expectedBytes)
	}

	s.walSeq = nextSeq
	s.walOps++
	s.walBytes = expectedBytes
	s.walFileInfo = pathAfter
	return nil
}

// writeCheckpointLocked atomically writes a compacted snapshot to <statePath>
// with the specified epoch/seq/spendSeq/maxTS, verifying active WAL file
// identity both before writing the checkpoint and before removing the old WAL
// (fixes V040-P1-01 across auto-compaction, Compact, and Close).
func (s *StateStore) writeCheckpointLocked(nextEpoch, nextSeq, spendSeq uint64, maxTS int64, reqs map[string][]int64, spends map[string][]spendEntry, pm *PendingMigration) (err error) {
	if s.path == "" && s.persistHook == nil {
		s.walEpoch = nextEpoch
		s.walSeq = nextSeq
		s.walOps = 0
		s.walBytes = 0
		s.walFileInfo = nil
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
		LastSpendSeq:     spendSeq,
		MaxLogicalTS:     maxTS,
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
			s.walFileInfo = nil
			s.compactions++
			return nil
		}
	}

	// Verify active WAL presence, size, and OS file identity BEFORE replacing
	// the checkpoint so an externally rotated or replaced WAL fails closed
	// before any state mutation commits (fixes V040-P1-01).
	if _, verr := s.verifyActiveWALLocked(); verr != nil {
		return verr
	}
	hadActiveWAL := s.walOps > 0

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

	// Only unlink <statePath>.wal when this store actually owned an active WAL,
	// and re-verify file identity right before unlinking so a concurrent
	// replacement file is preserved untouched and reconciliation is triggered.
	if hadActiveWAL {
		if _, verr := s.verifyActiveWALLocked(); verr != nil {
			if s.walFile != nil {
				_ = s.walFile.Close()
				s.walFile = nil
				s.walOpenedPath = ""
			}
			return fmt.Errorf("policy: checkpoint committed (epoch=%d seq=%d) but active WAL changed before cleanup (reconcile on restart): %w", nextEpoch, nextSeq, verr)
		}
		// Close WAL handle BEFORE unlinking (required on Windows, clean on Unix).
		if s.walFile != nil {
			if cerr := s.walFile.Close(); cerr != nil {
				s.walFile = nil
				s.walOpenedPath = ""
				return fmt.Errorf("policy: checkpoint committed (epoch=%d seq=%d) but close compacted WAL failed (reconcile on restart): %w", nextEpoch, nextSeq, cerr)
			}
			s.walFile = nil
			s.walOpenedPath = ""
		}
		wp := s.walPath()
		if rerr := os.Remove(wp); rerr != nil {
			return fmt.Errorf("policy: checkpoint committed (epoch=%d seq=%d) but remove compacted WAL %s failed (reconcile on restart): %w", nextEpoch, nextSeq, wp, rerr)
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
		s.walFileInfo = nil
	}

	s.walEpoch = nextEpoch
	s.walSeq = nextSeq
	s.walOps = 0
	s.walBytes = 0
	s.compactions++
	return nil
}
