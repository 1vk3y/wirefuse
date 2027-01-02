package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GenesisHash is the fixed predecessor hash for sequence #1 of every audit chain.
const GenesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// maxAuditLineBytes enforces an identical line limit between writer and verifier.
const maxAuditLineBytes = 4 * 1024 * 1024

var (
	// ErrClosed is returned when Record is called after Close.
	ErrClosed = errors.New("audit: logger is closed")
	// ErrBroken is returned once a write/sync error leaves on-disk chain state
	// uncertain; callers must fail closed until the log is reopened and verified.
	ErrBroken = errors.New("audit: logger entered fail-closed state after persistence error")
)

// Event is one immutable link in WireFuse's tamper-evident JSONL audit log.
// Raw secret material must NEVER be placed in any field.
type Event struct {
	Seq         uint64 `json:"seq"`
	Timestamp   string `json:"ts"`
	RequestID   string `json:"request_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	EventType   string `json:"event"`
	Service     string `json:"service,omitempty"`
	Method      string `json:"method,omitempty"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	IntentHash  string `json:"intent_hash,omitempty"`
	AmountMinor *int64 `json:"amount_minor,omitempty"`
	Payee       string `json:"payee,omitempty"`
	Currency    string `json:"currency,omitempty"`
	// Structured FX accounting snapshot: records evaluated base-currency risk
	// exposure on approval/denied events and actual settled ledger debit on
	// committed terminal events (V030-P2-03).
	LedgerAmountMinor   *int64 `json:"ledger_amount_minor,omitempty"`
	LedgerCurrency      string `json:"ledger_currency,omitempty"`
	FXRate              string `json:"fx_rate,omitempty"`
	Decision            string `json:"decision"`
	Reason              string `json:"reason,omitempty"`
	HTTPStatus          int    `json:"http_status,omitempty"`
	ApprovalID          string `json:"approval_id,omitempty"`
	Note                string `json:"note,omitempty"`
	SecretRedacted      bool   `json:"secret_redacted,omitempty"`
	Shadow              bool   `json:"shadow,omitempty"`
	ShadowWouldDecision string `json:"shadow_would_decision,omitempty"`
	ShadowWouldReason   string `json:"shadow_would_reason,omitempty"`
	PrevHash            string `json:"prev_hash"`
	Hash                string `json:"hash"`
}

// CloneEvent returns a defensive copy of ev with independent copies of all
// pointer fields (AmountMinor, LedgerAmountMinor) so downstream exporters,
// callbacks, and callers cannot mutate shared audit payload state
// (fixes V040-P1-03).
func CloneEvent(ev Event) Event {
	if ev.AmountMinor != nil {
		v := *ev.AmountMinor
		ev.AmountMinor = &v
	}
	if ev.LedgerAmountMinor != nil {
		v := *ev.LedgerAmountMinor
		ev.LedgerAmountMinor = &v
	}
	return ev
}

// ComputeHash deterministically hashes an Event with its Hash field zeroed.
func ComputeHash(ev Event) (string, error) {
	ev.Hash = ""
	raw, err := json.Marshal(ev)
	if err != nil {
		return "", fmt.Errorf("audit: marshal for hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

type loggerMode int

const (
	modeMemory loggerMode = iota
	modeFile
)

// ChainLogger appends hash-chained events to a local JSONL file (or memory-only
// when path is empty).
type ChainLogger struct {
	mu           sync.Mutex
	mode         loggerMode
	path         string
	file         *os.File
	closed       bool
	brokenErr    error
	lastSeq      uint64
	lastHash     string
	mem          []Event
	migrationIDs map[string]struct{}
}

// Open opens or creates a tamper-evident JSONL audit log. If an existing log is
// present, Open verifies its entire chain and trailing newline boundary before
// appending and fails closed on any detected corruption.
func Open(path string) (*ChainLogger, error) {
	if path == "" {
		return &ChainLogger{
			mode:         modeMemory,
			lastHash:     GenesisHash,
			migrationIDs: make(map[string]struct{}),
		}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir: %w", err)
	}

	var lastSeq uint64
	lastHash := GenesisHash
	migIDs := make(map[string]struct{})
	if info, err := os.Stat(path); err == nil {
		rep, seenMigIDs, verr := verifyFileCollectMigrations(path)
		if verr != nil {
			return nil, fmt.Errorf("audit: existing log failed integrity check: %w", verr)
		}
		if info.Size() > 0 {
			if err := verifyTrailingNewline(path, info.Size()); err != nil {
				return nil, err
			}
		}
		lastSeq = rep.Count
		lastHash = rep.HeadHash
		migIDs = seenMigIDs
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: stat log: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	return &ChainLogger{
		mode:         modeFile,
		path:         path,
		file:         f,
		lastSeq:      lastSeq,
		lastHash:     lastHash,
		migrationIDs: migIDs,
	}, nil
}

func verifyTrailingNewline(path string, size int64) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("audit: open for newline check: %w", err)
	}
	defer func() { _ = f.Close() }()
	var buf [1]byte
	if _, err := f.ReadAt(buf[:], size-1); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("audit: read trailing byte: %w", err)
	}
	if buf[0] != '\n' {
		return fmt.Errorf("audit: existing log %s is missing trailing newline (refusing to corrupt JSONL on append)", path)
	}
	return nil
}

// Record assigns the next sequence number, links PrevHash, computes Hash, and
// durably flushes the record. Fails closed if the logger is closed or entered a
// broken state after a prior persistence failure.
func (l *ChainLogger) Record(ev Event) (Event, error) {
	if l == nil {
		return CloneEvent(ev), nil
	}
	ev = CloneEvent(ev)
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return Event{}, ErrClosed
	}
	if l.brokenErr != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrBroken, l.brokenErr)
	}

	ev.Seq = l.lastSeq + 1
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.PrevHash = l.lastHash
	hash, err := ComputeHash(ev)
	if err != nil {
		return Event{}, err
	}
	ev.Hash = hash

	if l.mode == modeFile {
		if l.file == nil {
			l.brokenErr = errors.New("file handle missing")
			return Event{}, fmt.Errorf("%w: %v", ErrBroken, l.brokenErr)
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return Event{}, fmt.Errorf("audit: marshal event: %w", err)
		}
		if len(line)+1 > maxAuditLineBytes {
			return Event{}, fmt.Errorf("audit: event line length %d exceeds max %d bytes", len(line)+1, maxAuditLineBytes)
		}
		line = append(line, '\n')
		if _, err := l.file.Write(line); err != nil {
			l.brokenErr = fmt.Errorf("write event: %w", err)
			return Event{}, fmt.Errorf("audit: %w", l.brokenErr)
		}
		if err := l.file.Sync(); err != nil {
			l.brokenErr = fmt.Errorf("sync event: %w", err)
			return Event{}, fmt.Errorf("audit: %w", l.brokenErr)
		}
	} else {
		l.mem = append(l.mem, CloneEvent(ev))
	}

	l.lastSeq = ev.Seq
	l.lastHash = ev.Hash
	if ev.EventType == "STATE_LEGACY_UNITS_MIGRATED" && ev.RequestID != "" {
		if l.migrationIDs == nil {
			l.migrationIDs = make(map[string]struct{})
		}
		l.migrationIDs[ev.RequestID] = struct{}{}
	}
	return CloneEvent(ev), nil
}

// HasMigrationAudit reports whether a STATE_LEGACY_UNITS_MIGRATED audit event
// carrying migrationID as its RequestID has already been durably recorded in
// this audit chain (used for idempotent crash-recovery reconciliation).
func (l *ChainLogger) HasMigrationAudit(migrationID string) bool {
	if l == nil || migrationID == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.migrationIDs[migrationID]
	return ok
}

// Close flushes and closes the underlying audit file. Safe for concurrent and
// repeated calls; subsequent Record calls return ErrClosed instead of silently
// degrading into memory-only mode.
func (l *ChainLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true
	if l.mode != modeFile || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	return f.Close()
}

// Head returns the current sequence count and head hash.
func (l *ChainLogger) Head() (uint64, string) {
	if l == nil {
		return 0, GenesisHash
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastSeq, l.lastHash
}

// BrokenErr returns a non-nil error if the audit chain has entered a
// fail-closed broken or closed state (used by /readyz and /metrics).
func (l *ChainLogger) BrokenErr() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.brokenErr != nil {
		return l.brokenErr
	}
	if l.closed {
		return ErrClosed
	}
	return nil
}

// Events returns a snapshot of in-memory events (for memory-only test loggers).
func (l *ChainLogger) Events() []Event {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event(nil), l.mem...)
}

// VerifyReport summarizes the outcome of verifying a JSONL audit chain.
type VerifyReport struct {
	Path     string
	Count    uint64
	HeadHash string
}

// VerifyFile validates every line, sequence number, prev_hash pointer, and
// SHA-256 digest in a JSONL audit file.
func VerifyFile(path string) (VerifyReport, error) {
	rep, _, err := verifyFileCollectMigrations(path)
	return rep, err
}

func verifyFileCollectMigrations(path string) (VerifyReport, map[string]struct{}, error) {
	f, err := os.Open(path)
	if err != nil {
		return VerifyReport{}, nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxAuditLineBytes)

	var expectedSeq uint64 = 1
	prevHash := GenesisHash
	var count uint64
	migIDs := make(map[string]struct{})

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return VerifyReport{}, nil, fmt.Errorf("audit: line %d invalid JSON: %w", expectedSeq, err)
		}
		if ev.Seq != expectedSeq {
			return VerifyReport{}, nil, fmt.Errorf("audit: sequence mismatch at line %d: got seq=%d", expectedSeq, ev.Seq)
		}
		if ev.PrevHash != prevHash {
			return VerifyReport{}, nil, fmt.Errorf("audit: broken chain at seq=%d: prev_hash=%s want=%s", ev.Seq, ev.PrevHash, prevHash)
		}
		computed, err := ComputeHash(ev)
		if err != nil {
			return VerifyReport{}, nil, err
		}
		if ev.Hash != computed {
			return VerifyReport{}, nil, fmt.Errorf("audit: tampered record at seq=%d: stored=%s computed=%s", ev.Seq, ev.Hash, computed)
		}
		if ev.EventType == "STATE_LEGACY_UNITS_MIGRATED" && ev.RequestID != "" {
			migIDs[ev.RequestID] = struct{}{}
		}
		prevHash = ev.Hash
		count = ev.Seq
		expectedSeq++
	}
	if err := scanner.Err(); err != nil {
		return VerifyReport{}, nil, fmt.Errorf("audit: scan %s: %w", path, err)
	}
	return VerifyReport{
		Path:     path,
		Count:    count,
		HeadHash: prevHash,
	}, migIDs, nil
}
