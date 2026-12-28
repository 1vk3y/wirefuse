package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GenesisHash is the fixed predecessor hash for sequence #1 of every audit chain.
const GenesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Event is one immutable link in WireFuse's tamper-evident JSONL audit log.
// Raw secret material must NEVER be placed in any field.
type Event struct {
	Seq            uint64 `json:"seq"`
	Timestamp      string `json:"ts"`
	EventType      string `json:"event"`
	Service        string `json:"service,omitempty"`
	Method         string `json:"method,omitempty"`
	Host           string `json:"host,omitempty"`
	Path           string `json:"path,omitempty"`
	IntentHash     string `json:"intent_hash,omitempty"`
	AmountMinor    *int64 `json:"amount_minor,omitempty"`
	Payee          string `json:"payee,omitempty"`
	Currency       string `json:"currency,omitempty"`
	Decision       string `json:"decision"`
	Reason         string `json:"reason,omitempty"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	ApprovalID     string `json:"approval_id,omitempty"`
	SecretRedacted bool   `json:"secret_redacted,omitempty"`
	PrevHash       string `json:"prev_hash"`
	Hash           string `json:"hash"`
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

// ChainLogger appends hash-chained events to a local JSONL file (or memory-only
// when path is empty).
type ChainLogger struct {
	mu       sync.Mutex
	path     string
	file     *os.File
	lastSeq  uint64
	lastHash string
	mem      []Event
}

// Open opens or creates a tamper-evident JSONL audit log. If an existing log is
// present, Open verifies its entire chain before appending and fails closed on
// any detected corruption.
func Open(path string) (*ChainLogger, error) {
	if path == "" {
		return &ChainLogger{lastHash: GenesisHash}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir: %w", err)
	}

	var lastSeq uint64
	lastHash := GenesisHash
	if _, err := os.Stat(path); err == nil {
		rep, verr := VerifyFile(path)
		if verr != nil {
			return nil, fmt.Errorf("audit: existing log failed integrity check: %w", verr)
		}
		lastSeq = rep.Count
		lastHash = rep.HeadHash
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: stat log: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	return &ChainLogger{
		path:     path,
		file:     f,
		lastSeq:  lastSeq,
		lastHash: lastHash,
	}, nil
}

// Record assigns the next sequence number, links PrevHash, computes Hash, and
// durably flushes the record.
func (l *ChainLogger) Record(ev Event) (Event, error) {
	if l == nil {
		return ev, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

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

	if l.file != nil {
		line, err := json.Marshal(ev)
		if err != nil {
			return Event{}, fmt.Errorf("audit: marshal event: %w", err)
		}
		line = append(line, '\n')
		if _, err := l.file.Write(line); err != nil {
			return Event{}, fmt.Errorf("audit: write event: %w", err)
		}
		if err := l.file.Sync(); err != nil {
			return Event{}, fmt.Errorf("audit: sync event: %w", err)
		}
	} else {
		l.mem = append(l.mem, ev)
	}

	l.lastSeq = ev.Seq
	l.lastHash = ev.Hash
	return ev, nil
}

// Close flushes and closes the underlying audit file.
func (l *ChainLogger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.file.Close()
	l.file = nil
	return err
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
	f, err := os.Open(path)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("audit: open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var expectedSeq uint64 = 1
	prevHash := GenesisHash
	var count uint64

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return VerifyReport{}, fmt.Errorf("audit: line %d invalid JSON: %w", expectedSeq, err)
		}
		if ev.Seq != expectedSeq {
			return VerifyReport{}, fmt.Errorf("audit: sequence mismatch at line %d: got seq=%d", expectedSeq, ev.Seq)
		}
		if ev.PrevHash != prevHash {
			return VerifyReport{}, fmt.Errorf("audit: broken chain at seq=%d: prev_hash=%s want=%s", ev.Seq, ev.PrevHash, prevHash)
		}
		computed, err := ComputeHash(ev)
		if err != nil {
			return VerifyReport{}, err
		}
		if ev.Hash != computed {
			return VerifyReport{}, fmt.Errorf("audit: tampered record at seq=%d: stored=%s computed=%s", ev.Seq, ev.Hash, computed)
		}
		prevHash = ev.Hash
		count = ev.Seq
		expectedSeq++
	}
	if err := scanner.Err(); err != nil {
		return VerifyReport{}, fmt.Errorf("audit: scan %s: %w", path, err)
	}
	return VerifyReport{
		Path:     path,
		Count:    count,
		HeadHash: prevHash,
	}, nil
}
