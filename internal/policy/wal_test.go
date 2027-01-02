package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// abortWithoutCompactionForTest simulates an abrupt SIGKILL crash by closing
// the raw WAL handle and lock WITHOUT compacting pending WAL entries into
// state.json.
func abortWithoutCompactionForTest(s *StateStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile != nil {
		_ = s.walFile.Close()
		s.walFile = nil
		s.walOpenedPath = ""
	}
	s.closed = true
	if s.lock != nil {
		_ = s.lock.Close()
		s.lock = nil
	}
}

func TestV040WALAppendReplayAndAutoCompaction(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	walPath := statePath + ".wal"
	const unit = "fmt=json|amt=amount|scale=1|cur=|curdef=USD"

	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	// Threshold of 6 ops -> first 5 ops stay purely in WAL, 6th op compacts atomically!
	st.SetCompactionThresholds(6, 1024*1024)

	// Op 1: velocity
	if ok, err := st.CheckAndRecordVelocity("bank", 10); err != nil || !ok {
		t.Fatalf("vel 1: ok=%v err=%v", ok, err)
	}
	// Ops 2..4: reserve -> dispatch -> commit (spend=40)
	id1, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r1", unit, 40, 200)
	if err != nil || !ok {
		t.Fatalf("reserve 1: ok=%v err=%v", ok, err)
	}
	if err := st.MarkDispatched("bank", id1); err != nil {
		t.Fatalf("dispatch 1: %v", err)
	}
	if err := st.MarkCommitted("bank", id1); err != nil {
		t.Fatalf("commit 1: %v", err)
	}
	// Op 5: reserve 2 (will be compacted on op 6)
	id2, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r2", unit, 30, 200)
	if err != nil || !ok {
		t.Fatalf("reserve 2: ok=%v err=%v", ok, err)
	}

	ws := st.WALStats()
	if ws.PendingOps != 5 || ws.Compactions != 0 || ws.Epoch != 0 || ws.Seq != 5 {
		t.Fatalf("expected 5 pure WAL ops with 0 compactions before threshold, got %+v", ws)
	}
	if _, err := os.Stat(walPath); err != nil {
		t.Fatalf("expected WAL file %s to exist: %v", walPath, err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no checkpoint yet before threshold, got stat err=%v", err)
	}

	// Op 6: dispatch 2 -> crosses compactMaxOps=6 -> single atomic checkpoint compaction!
	if err := st.MarkDispatched("bank", id2); err != nil {
		t.Fatalf("dispatch 2 (triggers compaction): %v", err)
	}
	ws = st.WALStats()
	if ws.PendingOps != 0 || ws.Compactions != 1 || ws.Epoch != 1 || ws.Seq != 6 {
		t.Fatalf("expected automatic compaction at op 6, got %+v", ws)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected checkpoint %s after compaction: %v", statePath, err)
	}
	if _, err := os.Stat(walPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected WAL to be removed after compaction, stat err=%v", err)
	}

	// Op 7: commit 2 -> appends to fresh epoch=1 WAL; then simulate abrupt crash!
	if err := st.MarkCommitted("bank", id2); err != nil {
		t.Fatalf("commit 2: %v", err)
	}
	ws = st.WALStats()
	if ws.PendingOps != 1 || ws.Epoch != 1 || ws.Seq != 7 {
		t.Fatalf("expected epoch=1 seq=7 pending=1, got %+v", ws)
	}
	abortWithoutCompactionForTest(st)

	// Reopen after crash: MUST replay epoch=1 WAL on top of epoch=1 checkpoint!
	reopened, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("reopen after WAL crash: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if got := reopened.DailySpendSnapshot("bank"); got != 70 {
		t.Fatalf("reopened spend = %d, want 70 (40 + 30)", got)
	}
	if status, ok := reopened.SpendStatusOf("bank", id2); !ok || status != SpendCommitted {
		t.Fatalf("id2 status = (%q, %v), want (committed, true)", status, ok)
	}

	// Byte-threshold auto-compaction check.
	reopened.SetCompactionThresholds(1000, 128) // tiny byte cap forces compaction
	if ok, err := reopened.CheckAndRecordVelocity("bank", 10); err != nil || !ok {
		t.Fatalf("vel byte compaction: ok=%v err=%v", ok, err)
	}
	if ws2 := reopened.WALStats(); ws2.Compactions < 1 || ws2.PendingOps != 0 {
		t.Fatalf("expected byte-threshold auto-compaction, got %+v", ws2)
	}
}

func TestV040WALCrashRecoveryReservedDiscardedDispatchingToUnknown(t *testing.T) {
	for _, withCheckpoint := range []bool{false, true} {
		name := "wal_only_no_checkpoint"
		if withCheckpoint {
			name = "checkpoint_plus_wal"
		}
		t.Run(name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			const unit = "fmt=json|amt=amount|scale=1|cur=|curdef=USD"

			st, err := OpenState(statePath)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			if withCheckpoint {
				id0, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r0", unit, 10, 500)
				if err != nil || !ok {
					t.Fatalf("seed r0: %v", err)
				}
				_ = st.MarkDispatched("bank", id0)
				_ = st.MarkCommitted("bank", id0)
				if err := st.Compact(); err != nil {
					t.Fatalf("Compact: %v", err)
				}
			}

			// 1. Committed spend (20) -> MUST survive.
			idCommit, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r-commit", unit, 20, 500)
			_ = st.MarkDispatched("bank", idCommit)
			_ = st.MarkCommitted("bank", idCommit)

			// 2. In-flight DISPATCHING spend (35) -> MUST promote to UNKNOWN and remain counted!
			idDisp, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r-disp", unit, 35, 500)
			_ = st.MarkDispatched("bank", idDisp)

			// 3. Orphaned RESERVED spend (50) -> MUST be discarded on crash recovery!
			idRes, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r-res", unit, 50, 500)

			// 4. Explicitly RELEASED spend (40) -> MUST remain absent!
			idRel, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r-rel", unit, 40, 500)
			_ = st.ReleaseSpend("bank", idRel)

			// 5. Velocity timestamp -> MUST survive!
			if ok, err := st.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
				t.Fatalf("vel: ok=%v err=%v", ok, err)
			}

			abortWithoutCompactionForTest(st)

			reopened, err := OpenState(statePath)
			if err != nil {
				t.Fatalf("OpenState recovery: %v", err)
			}
			defer func() { _ = reopened.Close() }()

			wantSpend := int64(20 + 35)
			if withCheckpoint {
				wantSpend += 10
			}
			if got := reopened.DailySpendSnapshot("bank"); got != wantSpend {
				t.Fatalf("recovered spend = %d, want %d", got, wantSpend)
			}
			if stCommit, ok := reopened.SpendStatusOf("bank", idCommit); !ok || stCommit != SpendCommitted {
				t.Fatalf("committed entry lost/altered: (%q, %v)", stCommit, ok)
			}
			if stDisp, ok := reopened.SpendStatusOf("bank", idDisp); !ok || stDisp != SpendUnknown {
				t.Fatalf("DISPATCHING entry expected UNKNOWN after crash, got (%q, %v)", stDisp, ok)
			}
			if _, ok := reopened.SpendStatusOf("bank", idRes); ok {
				t.Fatalf("orphaned RESERVED entry %s was not discarded on crash recovery", idRes)
			}
			if _, ok := reopened.SpendStatusOf("bank", idRel); ok {
				t.Fatalf("released entry %s resurrected after crash recovery", idRel)
			}
			// Velocity window preserved: 1 used before crash -> 2nd allowed, 3rd blocked!
			if ok, err := reopened.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
				t.Fatalf("2nd velocity expected allow, got ok=%v err=%v", ok, err)
			}
			if ok, err := reopened.CheckAndRecordVelocity("bank", 2); err != nil || ok {
				t.Fatalf("3rd velocity expected deny, got ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestV040WALCorruptionAndFencingFailClosed(t *testing.T) {
	makeSeededCrash := func(t *testing.T) (string, string) {
		t.Helper()
		statePath := filepath.Join(t.TempDir(), "state.json")
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		id, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 25, 100)
		_ = st.MarkDispatched("bank", id)
		_ = st.MarkCommitted("bank", id)
		abortWithoutCompactionForTest(st)
		return statePath, statePath + ".wal"
	}

	t.Run("crc32_bit_flip_fails_closed", func(t *testing.T) {
		statePath, walPath := makeSeededCrash(t)
		raw, err := os.ReadFile(walPath)
		if err != nil {
			t.Fatalf("read WAL: %v", err)
		}
		// Flip 1 byte inside amount_minor ("25" -> "26") without updating crc32!
		tampered := bytes.Replace(raw, []byte(`"amount_minor":25`), []byte(`"amount_minor":26`), 1)
		if bytes.Equal(raw, tampered) {
			t.Fatal("failed to locate amount_minor in WAL")
		}
		_ = os.WriteFile(walPath, tampered, 0o600)
		if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "crc32") {
			t.Fatalf("expected CRC32 failure on 1-byte WAL tamper, got %v", err)
		}
	})

	t.Run("truncated_trailing_newline_fails_closed", func(t *testing.T) {
		statePath, walPath := makeSeededCrash(t)
		raw, _ := os.ReadFile(walPath)
		_ = os.WriteFile(walPath, raw[:len(raw)-1], 0o600)
		if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "trailing newline") {
			t.Fatalf("expected truncated WAL failure, got %v", err)
		}
	})

	t.Run("empty_wal_without_checkpoint_fails_closed", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		_ = os.WriteFile(statePath+".wal", nil, 0o600)
		if _, err := OpenState(statePath); err == nil {
			t.Fatal("expected 0-byte WAL without checkpoint to fail closed")
		}
	})

	t.Run("empty_wal_with_checkpoint_fails_closed", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		id, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 25, 100)
		_ = st.MarkDispatched("bank", id)
		_ = st.MarkCommitted("bank", id)
		_ = st.Close() // compacts to checkpoint

		// Simulate external truncation of WAL file to 0 bytes alongside valid checkpoint.
		_ = os.WriteFile(statePath+".wal", nil, 0o600)
		if _, err := OpenState(statePath); err == nil {
			t.Fatal("expected 0-byte WAL alongside checkpoint to fail closed")
		}
	})

	t.Run("superseded_wal_with_seq_above_checkpoint_fails_closed", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		id, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 25, 100)
		_ = st.MarkDispatched("bank", id)
		_ = st.MarkCommitted("bank", id)
		_ = st.Compact() // epoch=1, seq=3
		_ = st.Close()

		// Plant an older-epoch WAL whose seq (99) exceeds checkpoint seq (3) -> must fail closed!
		badStale, _ := encodeWALRecord(walRecord{
			Epoch: 0, Seq: 99, Op: walOpVelocity, Service: "bank", Timestamp: time.Now().UnixNano(),
		})
		_ = os.WriteFile(statePath+".wal", badStale, 0o600)
		if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "exceeds checkpoint seq") {
			t.Fatalf("expected superseded WAL seq mismatch error, got %v", err)
		}
	})

	t.Run("future_wal_epoch_fails_closed", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		line, _ := encodeWALRecord(walRecord{Epoch: 5, Seq: 1, Op: walOpVelocity, Service: "bank", Timestamp: time.Now().UnixNano()})
		_ = os.WriteFile(statePath+".wal", line, 0o600)
		if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "exceeds checkpoint epoch") {
			t.Fatalf("expected future WAL epoch error, got %v", err)
		}
	})

	t.Run("non_monotonic_seq_fails_closed", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		now := time.Now().UnixNano()
		l1, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 2, Op: walOpVelocity, Service: "bank", Timestamp: now})
		l2, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 2, Op: walOpVelocity, Service: "bank", Timestamp: now + 1})
		_ = os.WriteFile(statePath+".wal", append(l1, l2...), 0o600)
		if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "non-monotonic seq") {
			t.Fatalf("expected non-monotonic seq error, got %v", err)
		}
	})

	t.Run("superseded_older_epoch_wal_safely_cleaned_up", func(t *testing.T) {
		// Simulate crash right after checkpoint Rename(epoch=2) and before os.Remove(wal epoch=1)!
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		id, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 60, 100)
		_ = st.MarkDispatched("bank", id)
		_ = st.MarkCommitted("bank", id)
		_ = st.Compact() // epoch -> 1
		_ = st.Compact() // epoch -> 2
		_ = st.Close()

		// Plant valid strictly-older epoch=1 WAL leftover alongside epoch=2 checkpoint.
		staleLine, _ := encodeWALRecord(walRecord{
			Epoch: 1, Seq: 1, Op: walOpVelocity, Service: "bank", Timestamp: time.Now().UnixNano(),
		})
		_ = os.WriteFile(walPath, staleLine, 0o600)

		reopened, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("superseded older-epoch WAL should clean up safely, got %v", err)
		}
		defer func() { _ = reopened.Close() }()
		if got := reopened.DailySpendSnapshot("bank"); got != 60 {
			t.Fatalf("checkpoint spend lost after superseded WAL cleanup: got %d want 60", got)
		}
		if _, err := os.Stat(walPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected superseded WAL to be removed, stat err=%v", err)
		}
	})
}

func TestV040WALAppendAndCompactionFailureLockBrokenState(t *testing.T) {
	// 1. Pure WAL append failure across all 6 ledger paths locks BrokenErr without mutating memory!
	for _, opName := range []string{"velocity", "reserve", "dispatch", "commit", "unknown", "release"} {
		t.Run("append_"+opName, func(t *testing.T) {
			st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			defer func() { _ = st.Close() }()

			failNext := false
			st.persistHook = func(_ string, _ []byte) error {
				if failNext {
					return errors.New("simulated WAL I/O failure")
				}
				return nil
			}

			var opErr error
			switch opName {
			case "velocity":
				failNext = true
				_, opErr = st.CheckAndRecordVelocity("svc", 5)
			case "reserve":
				failNext = true
				_, _, _, opErr = st.ReserveDailySpendWithUnit("svc", "r1", "u1", 20, 100)
			case "dispatch":
				id, _, _, _ := st.ReserveDailySpendWithUnit("svc", "r1", "u1", 20, 100)
				failNext = true
				opErr = st.MarkDispatched("svc", id)
			case "commit":
				id, _, _, _ := st.ReserveDailySpendWithUnit("svc", "r1", "u1", 20, 100)
				_ = st.MarkDispatched("svc", id)
				failNext = true
				opErr = st.MarkCommitted("svc", id)
			case "unknown":
				id, _, _, _ := st.ReserveDailySpendWithUnit("svc", "r1", "u1", 20, 100)
				_ = st.MarkDispatched("svc", id)
				failNext = true
				opErr = st.MarkUnknown("svc", id)
			case "release":
				id, _, _, _ := st.ReserveDailySpendWithUnit("svc", "r1", "u1", 20, 100)
				failNext = true
				opErr = st.ReleaseSpend("svc", id)
			}
			if opErr == nil {
				t.Fatalf("expected WAL append error on %s", opName)
			}
			if st.BrokenErr() == nil || !errors.Is(st.CheckWritable(), ErrStateBroken) {
				t.Fatalf("expected ErrStateBroken after WAL append failure on %s", opName)
			}
		})
	}

	// 2. Compaction failure preserves previously synced WAL records intact on restart!
	t.Run("compaction_failure_preserves_prior_wal", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		st.SetCompactionThresholds(4, 1024*1024)

		// Ops 1..3 stay in WAL (committed spend=45).
		id1, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 45, 200)
		_ = st.MarkDispatched("bank", id1)
		_ = st.MarkCommitted("bank", id1)

		// Block state.json with a non-empty directory so op 4's auto-compaction fails with real OS error!
		if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
			t.Fatalf("mkdir blocker: %v", err)
		}
		if _, _, _, err := st.ReserveDailySpendWithUnit("bank", "r2", "u1", 30, 200); err == nil {
			t.Fatal("expected op 4 auto-compaction to fail when state.json is a directory")
		}
		if st.BrokenErr() == nil {
			t.Fatal("expected BrokenErr() after compaction failure")
		}
		_ = st.Close()

		// Ops fixes disk blocker and restarts -> previously synced 45 MUST survive from WAL!
		_ = os.RemoveAll(statePath)
		reopened, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("reopen after compaction failure recovery: %v", err)
		}
		defer func() { _ = reopened.Close() }()
		if got := reopened.DailySpendSnapshot("bank"); got != 45 {
			t.Fatalf("previously synced WAL spend lost after compaction failure: got %d want 45", got)
		}
	})
}

func TestV040WALConcurrentThroughputAndCompaction(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	st.SetCompactionThresholds(16, 1024*1024)

	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			svc := fmt.Sprintf("svc-%d", wid)
			for i := 0; i < perWorker; i++ {
				id, _, ok, err := st.ReserveDailySpendWithUnit(svc, fmt.Sprintf("req-%d-%d", wid, i), "u1", 5, 1000)
				if err != nil || !ok {
					errCh <- fmt.Errorf("reserve %s/%d: ok=%v err=%v", svc, i, ok, err)
					return
				}
				if i%2 == 0 {
					if err := st.MarkDispatched(svc, id); err != nil {
						errCh <- err
						return
					}
					if err := st.MarkCommitted(svc, id); err != nil {
						errCh <- err
						return
					}
				} else {
					if err := st.ReleaseSpend(svc, id); err != nil {
						errCh <- err
						return
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WAL error: %v", err)
	}
	ws := st.WALStats()
	if ws.Compactions == 0 {
		t.Fatalf("expected automatic WAL compactions during concurrent run, got %+v", ws)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := OpenState(statePath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	for w := 0; w < workers; w++ {
		svc := fmt.Sprintf("svc-%d", w)
		// Half committed (5 * 5 = 25), half released!
		if got := reopened.DailySpendSnapshot(svc); got != 25 {
			t.Fatalf("%s spend = %d, want 25", svc, got)
		}
	}
}

type stubStateBackend struct {
	mu           sync.Mutex
	spend        map[string]int64
	reserveCalls int
	commitCalls  int
}

func (b *stubStateBackend) CheckAndRecordVelocity(_ string, _ int) (bool, error) { return true, nil }
func (b *stubStateBackend) ReserveDailySpendWithUnit(service, _ string, _ string, amountMinor, dailyLimit int64) (string, int64, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reserveCalls++
	if b.spend[service]+amountMinor > dailyLimit {
		return "", b.spend[service], false, nil
	}
	b.spend[service] += amountMinor
	return "stub-res-1", b.spend[service], true, nil
}
func (b *stubStateBackend) MarkDispatched(_, _ string) error { return nil }
func (b *stubStateBackend) MarkCommitted(_, _ string) error {
	b.mu.Lock()
	b.commitCalls++
	b.mu.Unlock()
	return nil
}
func (b *stubStateBackend) MarkUnknown(_, _ string) error  { return nil }
func (b *stubStateBackend) ReleaseSpend(_, _ string) error { return nil }
func (b *stubStateBackend) CheckSpecsCompatibility(_ map[string]ServiceLedgerSpec, _ map[string]string) error {
	return nil
}
func (b *stubStateBackend) BindEnforcedSpecs(_ map[string]ServiceLedgerSpec) error { return nil }
func (b *stubStateBackend) DailySpendSnapshot(service string) int64                { return b.spend[service] }
func (b *stubStateBackend) ActiveSpendSnapshots() map[string]int64                 { return b.spend }
func (b *stubStateBackend) CheckWritable() error                                   { return nil }
func (b *stubStateBackend) BrokenErr() error                                       { return nil }
func (b *stubStateBackend) Close() error                                           { return nil }

func TestV040CustomStateBackendInterface(t *testing.T) {
	cfg, err := Parse([]byte(`version: 1
services:
  - name: "custom-be"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/pay"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
      daily_limit: 100
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	be := &stubStateBackend{spend: make(map[string]int64)}
	if err := CheckReloadLedgerCompatibility(cfg, cfg, be); err != nil {
		t.Fatalf("CheckReloadLedgerCompatibility: %v", err)
	}
	eng := NewEngine(cfg, be)
	r1 := eng.EvaluateRequest(EvalInput{RequestID: "1", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/pay", Body: []byte(`{"amount":60}`)})
	if r1.Decision != DecisionAllow || r1.SpendReserveID != "stub-res-1" {
		t.Fatalf("r1 expected ALLOW via custom StateBackend, got %+v", r1)
	}
	r2 := eng.EvaluateRequest(EvalInput{RequestID: "2", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true, Path: "/v1/pay", Body: []byte(`{"amount":50}`)})
	if r2.Decision != DecisionDeny || r2.ReasonCode != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("r2 expected DAILY_LIMIT_EXCEEDED via custom StateBackend, got %+v", r2)
	}
	if be.reserveCalls != 2 {
		t.Fatalf("expected 2 ReserveDailySpendWithUnit calls on custom backend, got %d", be.reserveCalls)
	}
}
