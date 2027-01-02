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
		l1, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 1, Op: walOpVelocity, Service: "bank", Timestamp: now})
		l2, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 1, Op: walOpVelocity, Service: "bank", Timestamp: now + 1})
		_ = os.WriteFile(statePath+".wal", append(l1, l2...), 0o600)
		if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "sequence gap or out-of-order seq 1 (expected 2)") {
			t.Fatalf("expected sequence gap/out-of-order error, got %v", err)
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

// TestV040R2P001PendingReservationRemainsCountedPast24h verifies that still-executable
// RESERVED and DISPATCHING entries remain counted against the rolling 24h daily_limit
// and snapshots even after 24h + 1ns (closing V040-P0-01 under both WAL and compaction).
func TestV040R2P001PendingReservationRemainsCountedPast24h(t *testing.T) {
	for _, maxOps := range []int{1, 512} {
		t.Run(fmt.Sprintf("compactMaxOps=%d", maxOps), func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			base := time.Now().UTC().Truncate(time.Second)
			cur := base
			st, err := OpenState(statePath)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			st.now = func() time.Time { return cur }
			st.SetCompactionThresholds(maxOps, 1024*1024)

			res70, after, ok, err := st.ReserveDailySpendWithUnit("bank", "req-70", "u1", 70, 100)
			if err != nil || !ok || after != 70 {
				t.Fatalf("reserve 70 failed: id=%q after=%d ok=%v err=%v", res70, after, ok, err)
			}

			// Exact 24h boundary: 40 denied.
			cur = base.Add(24 * time.Hour)
			if _, _, ok, err := st.ReserveDailySpendWithUnit("bank", "req-40-at24h", "u1", 40, 100); err != nil || ok {
				t.Fatalf("at 24h expected deny for 40 while 70 reserved, got ok=%v err=%v", ok, err)
			}

			// 24h + 1ns: RESERVED 70 is STILL executable -> MUST still block 40 and appear in snapshots!
			cur = base.Add(24*time.Hour + time.Nanosecond)
			if got := st.DailySpendSnapshot("bank"); got != 70 {
				t.Fatalf("V040-P0-01 REGRESSION: DailySpendSnapshot at 24h+1ns=%d want 70", got)
			}
			if snaps := st.ActiveSpendSnapshots(); snaps["bank"] != 70 {
				t.Fatalf("V040-P0-01 REGRESSION: ActiveSpendSnapshots at 24h+1ns=%d want 70", snaps["bank"])
			}
			if _, _, ok, err := st.ReserveDailySpendWithUnit("bank", "req-40-past24h", "u1", 40, 100); err != nil || ok {
				t.Fatalf("V040-P0-01 REGRESSION: 40 allowed at 24h+1ns while 70 still RESERVED (ok=%v err=%v)", ok, err)
			}

			// Also verify DISPATCHING past 24h+1ns remains counted and commits as 70 (not double-counted).
			if err := st.MarkDispatched("bank", res70); err != nil {
				t.Fatalf("MarkDispatched: %v", err)
			}
			cur = cur.Add(24*time.Hour + time.Nanosecond)
			if _, _, ok, err := st.ReserveDailySpendWithUnit("bank", "req-40-disp", "u1", 40, 100); err != nil || ok {
				t.Fatalf("V040-P0-01 REGRESSION: 40 allowed while 70 DISPATCHING past 24h (ok=%v err=%v)", ok, err)
			}
			if err := st.MarkCommitted("bank", res70); err != nil {
				t.Fatalf("MarkCommitted: %v", err)
			}
			if got := st.DailySpendSnapshot("bank"); got != 70 {
				t.Fatalf("expected committed snapshot=70 (single counted), got %d", got)
			}
			if err := st.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			// Separate store: releasing a >24h RESERVED entry immediately frees capacity!
			st2, err := OpenState(filepath.Join(t.TempDir(), "state2.json"))
			if err != nil {
				t.Fatalf("OpenState 2: %v", err)
			}
			defer func() { _ = st2.Close() }()
			cur2 := base
			st2.now = func() time.Time { return cur2 }
			st2.SetCompactionThresholds(maxOps, 1024*1024)
			rID, _, ok, err := st2.ReserveDailySpendWithUnit("bank", "req-rel", "u1", 70, 100)
			if err != nil || !ok {
				t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
			}
			cur2 = base.Add(24*time.Hour + time.Nanosecond)
			if err := st2.ReleaseSpend("bank", rID); err != nil {
				t.Fatalf("ReleaseSpend past 24h: %v", err)
			}
			if _, after2, ok, err := st2.ReserveDailySpendWithUnit("bank", "req-after-rel", "u1", 40, 100); err != nil || !ok || after2 != 40 {
				t.Fatalf("after releasing 70, 40 should succeed: after=%d ok=%v err=%v", after2, ok, err)
			}
		})
	}
}

// TestV040R2P002AndP201WALContiguousSequenceFencing verifies strict contiguous
// sequence fencing for both active-epoch WAL replay (closing V040-P0-02) and
// superseded older-epoch WAL cleanup (closing V040-P2-01), preserving files and
// releasing file locks on failure.
func TestV040R2P002AndP201WALContiguousSequenceFencing(t *testing.T) {
	// 1. Missing middle records (committed 70 dropped from middle) MUST fail closed
	// both with and without an existing checkpoint!
	for _, withCheckpoint := range []bool{false, true} {
		t.Run(fmt.Sprintf("active_middle_gap_ckpt=%v", withCheckpoint), func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "state.json")
			walPath := statePath + ".wal"
			st, err := OpenState(statePath)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			if withCheckpoint {
				_, _ = st.CheckAndRecordVelocity("other", 10)
				_ = st.Compact() // epoch=1, seq=1
			}
			_, _ = st.CheckAndRecordVelocity("bank", 10)                             // seq +1
			id, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 70, 100) // seq +2
			_ = st.MarkDispatched("bank", id)                                        // seq +3
			_ = st.MarkCommitted("bank", id)                                         // seq +4
			_, _ = st.CheckAndRecordVelocity("bank", 10)                             // seq +5
			abortWithoutCompactionForTest(st)

			raw, err := os.ReadFile(walPath)
			if err != nil {
				t.Fatalf("read WAL: %v", err)
			}
			lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
			if len(lines) != 5 {
				t.Fatalf("expected 5 WAL lines, got %d", len(lines))
			}

			// Drop middle 3 lines (the entire 70 reserve/dispatch/commit!), keeping lines 0 and 4.
			gapped := append(append([]byte(nil), lines[0]...), '\n')
			gapped = append(gapped, lines[4]...)
			gapped = append(gapped, '\n')
			if err := os.WriteFile(walPath, gapped, 0o600); err != nil {
				t.Fatalf("write gapped WAL: %v", err)
			}
			if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "expected") {
				t.Fatalf("V040-P0-02 REGRESSION: middle-gapped WAL opened instead of failing closed: err=%v", err)
			}
			// Original file must remain intact on disk.
			if got, _ := os.ReadFile(walPath); !bytes.Equal(got, gapped) {
				t.Fatal("failed OpenState mutated WAL file on disk")
			}

			// Drop first line (missing checkpointSeq+1).
			missingFirst := append(append([]byte(nil), lines[1]...), '\n')
			if err := os.WriteFile(walPath, missingFirst, 0o600); err != nil {
				t.Fatalf("write missing-first WAL: %v", err)
			}
			if _, err := OpenState(statePath); err == nil || !strings.Contains(err.Error(), "line 1") {
				t.Fatalf("V040-P0-02 REGRESSION: missing-first WAL opened: err=%v", err)
			}

			// Restoring intact copy proves lock was properly released on previous failures!
			if err := os.WriteFile(walPath, raw, 0o600); err != nil {
				t.Fatalf("restore WAL: %v", err)
			}
			reopened, err := OpenState(statePath)
			if err != nil {
				t.Fatalf("reopen intact WAL after failed opens: %v", err)
			}
			defer func() { _ = reopened.Close() }()
			if got := reopened.DailySpendSnapshot("bank"); got != 70 {
				t.Fatalf("expected restored spend=70, got %d", got)
			}
		})
	}

	// 2. Superseded older-epoch WAL: out-of-order, duplicate, or gapped old lines MUST fail closed
	// and preserve file; valid contiguous old lines (both manual Compact and auto-compaction) clean up!
	t.Run("superseded_wal_contiguous_vs_corrupt", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		id, _, _, _ := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 70, 100)
		_ = st.MarkDispatched("bank", id)
		_ = st.MarkCommitted("bank", id)
		_ = st.Compact() // epoch=1, seq=3
		_ = st.Close()

		now := time.Now().UnixNano()
		// Out-of-order superseded WAL (seq 2 then seq 1) -> MUST fail closed and NOT remove file!
		l2, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 2, Op: walOpVelocity, Service: "bank", Timestamp: now})
		l1, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 1, Op: walOpVelocity, Service: "bank", Timestamp: now + 1})
		_ = os.WriteFile(walPath, append(l2, l1...), 0o600)
		if _, err := OpenState(statePath); err == nil {
			t.Fatal("V040-P2-01 REGRESSION: out-of-order superseded WAL was silently cleaned up")
		}
		if _, err := os.Stat(walPath); err != nil {
			t.Fatalf("corrupt superseded WAL should have been preserved on disk: %v", err)
		}

		// Duplicate seq in superseded WAL (seq 1, seq 1) -> MUST fail closed!
		_ = os.WriteFile(walPath, append(l1, l1...), 0o600)
		if _, err := OpenState(statePath); err == nil {
			t.Fatal("V040-P2-01 REGRESSION: duplicate-seq superseded WAL was silently cleaned up")
		}

		// Valid contiguous superseded WAL (seq 1, seq 2 < checkpoint seq 3, mimicking auto-compaction) -> cleaned up!
		l1Ok, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 1, Op: walOpVelocity, Service: "bank", Timestamp: now})
		l2Ok, _ := encodeWALRecord(walRecord{Epoch: 0, Seq: 2, Op: walOpVelocity, Service: "bank", Timestamp: now + 1})
		_ = os.WriteFile(walPath, append(l1Ok, l2Ok...), 0o600)
		reopened, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("valid contiguous superseded WAL should clean up: %v", err)
		}
		defer func() { _ = reopened.Close() }()
		if got := reopened.DailySpendSnapshot("bank"); got != 70 {
			t.Fatalf("expected checkpoint spend=70, got %d", got)
		}
		if _, err := os.Stat(walPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected valid superseded WAL removed, stat err=%v", err)
		}
	})
}

// TestV040R2P101ExternalWALRotationAndReplacementFailClosed verifies that moving,
// deleting, or replacing an active <state>.wal externally triggers immediate
// Fail-Closed BrokenErr across ALL persistence paths (normal append, default
// 511->512 auto-compaction, byte-threshold auto-compaction, manual Compact(),
// Close(), and reopened uncached-fd stores), preserving replacement files intact
// and cleanly releasing locks on Close() (closing V040-P1-01).
func TestV040R2P101ExternalWALRotationAndReplacementFailClosed(t *testing.T) {
	// Helper: replace walPath with a distinct file holding identical bytes.
	// On Windows while an open handle exists without FILE_SHARE_DELETE, NTFS
	// itself may reject os.Rename with ERROR_SHARING_VIOLATION /
	// ERROR_LOCK_VIOLATION (osBlocked=true); any unrelated error fails the test
	// immediately, and uncached-fd subtests always execute real replacement.
	rotateOrReplace := func(t *testing.T, walPath string, replaceSameBytes bool) (origBytes []byte, osBlocked bool) {
		t.Helper()
		raw, err := os.ReadFile(walPath)
		if err != nil {
			t.Fatalf("read WAL before rotate/replace: %v", err)
		}
		if err := os.Rename(walPath, walPath+".rotated"); err != nil {
			if isWindowsSharingConflict(err) {
				after, rerr := os.ReadFile(walPath)
				if rerr != nil || !bytes.Equal(after, raw) {
					t.Fatalf("OS sharing conflict returned (%v) but WAL changed on disk: rerr=%v", err, rerr)
				}
				return raw, true
			}
			t.Fatalf("rename WAL failed with non-sharing error: %v", err)
		}
		if replaceSameBytes {
			if err := os.WriteFile(walPath, raw, 0o600); err != nil {
				t.Fatalf("write replacement WAL: %v", err)
			}
		}
		return raw, false
	}

	t.Run("rotated_after_cached_fd", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		defer func() { _ = st.Close() }()

		_, _ = st.CheckAndRecordVelocity("bank", 10)
		id, _, _, err := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 45, 100)
		if err != nil {
			t.Fatalf("reserve: %v", err)
		}
		if st.walFile == nil {
			t.Fatal("expected cached open WAL fd after 2nd op")
		}

		_, osBlocked := rotateOrReplace(t, walPath, false)
		if osBlocked {
			t.Log("branch=windows_ntfs_sharing_blocked: verifying original WAL and store remain healthy")
			if err := st.MarkDispatched("bank", id); err != nil {
				t.Fatalf("expected healthy store after OS-blocked rename, got %v", err)
			}
			return
		}
		t.Log("branch=external_wal_rotated_detected_fail_closed")
		if err := st.MarkDispatched("bank", id); err == nil {
			t.Fatal("V040-P1-01 REGRESSION: append succeeded after active WAL was rotated away")
		}
		if st.BrokenErr() == nil || !errors.Is(st.CheckWritable(), ErrStateBroken) {
			t.Fatalf("expected ErrStateBroken after WAL rotation, got %v", st.BrokenErr())
		}
	})

	t.Run("rotated_after_first_atomic_op_no_cached_fd", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		defer func() { _ = st.Close() }()

		// Op 1 creates WAL atomically without keeping s.walFile open (rename works on Unix AND Windows).
		if _, err := st.CheckAndRecordVelocity("bank", 10); err != nil {
			t.Fatalf("op 1 velocity: %v", err)
		}
		if err := os.Rename(walPath, walPath+".1"); err != nil {
			t.Fatalf("rename uncached WAL: %v", err)
		}
		t.Log("branch=external_wal_rotated_detected_fail_closed")
		if _, err := st.CheckAndRecordVelocity("bank", 10); err == nil {
			t.Fatal("V040-P1-01 REGRESSION: op 2 silently recreated missing active WAL")
		}
		if _, err := os.Stat(walPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected no replacement WAL created on disk, stat err=%v", err)
		}
		if st.BrokenErr() == nil {
			t.Fatal("expected BrokenErr set after missing active WAL")
		}
	})

	t.Run("replaced_after_first_atomic_op_and_after_reopen_no_cached_fd", func(t *testing.T) {
		// Runs identically on Unix AND Windows (no open WAL handle cached),
		// exercising eager handle-backed File.Stat() identity from both atomic
		// creation and replayWALFile!
		for _, afterReopen := range []bool{false, true} {
			t.Run(fmt.Sprintf("afterReopen=%v", afterReopen), func(t *testing.T) {
				statePath := filepath.Join(t.TempDir(), "state.json")
				walPath := statePath + ".wal"
				st, err := OpenState(statePath)
				if err != nil {
					t.Fatalf("OpenState: %v", err)
				}
				if _, err := st.CheckAndRecordVelocity("bank", 10); err != nil {
					t.Fatalf("op 1 velocity: %v", err)
				}
				if afterReopen {
					abortWithoutCompactionForTest(st)
					st, err = OpenState(statePath)
					if err != nil {
						t.Fatalf("reopen OpenState: %v", err)
					}
				}
				defer func() { _ = st.Close() }()

				origBytes, osBlocked := rotateOrReplace(t, walPath, true)
				if osBlocked {
					t.Fatal("expected uncached WAL replacement to succeed even on Windows")
				}
				t.Log("branch=external_wal_replaced_detected_fail_closed")
				if _, err := st.CheckAndRecordVelocity("bank", 10); err == nil {
					t.Fatal("V040-P1-01 REGRESSION: append succeeded after uncached WAL was replaced with equal-size file")
				}
				if st.BrokenErr() == nil {
					t.Fatal("expected BrokenErr after equal-size WAL replacement")
				}
				if got, err := os.ReadFile(walPath); err != nil || !bytes.Equal(got, origBytes) {
					t.Fatalf("replacement WAL was not preserved byte-for-byte: err=%v", err)
				}
			})
		}
	})

	t.Run("replaced_with_same_size_different_inode", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		defer func() { _ = st.Close() }()

		_, _ = st.CheckAndRecordVelocity("bank", 10)
		_, _ = st.CheckAndRecordVelocity("bank", 10)
		origBytes, osBlocked := rotateOrReplace(t, walPath, true)
		if osBlocked {
			t.Log("branch=windows_ntfs_sharing_blocked: verifying original WAL and store remain healthy")
			if _, err := st.CheckAndRecordVelocity("bank", 10); err != nil {
				t.Fatalf("expected healthy store after OS-blocked replace, got %v", err)
			}
			return
		}
		t.Log("branch=external_wal_replaced_detected_fail_closed")
		if _, err := st.CheckAndRecordVelocity("bank", 10); err == nil {
			t.Fatal("V040-P1-01 REGRESSION: append succeeded after active WAL inode was replaced")
		}
		if st.BrokenErr() == nil {
			t.Fatal("expected BrokenErr after WAL inode replacement")
		}
		if got, err := os.ReadFile(walPath); err != nil || !bytes.Equal(got, origBytes) {
			t.Fatalf("replacement WAL should remain intact on disk: err=%v", err)
		}
	})

	// Round 2 Section 3.1 Experiment B: default 512-op threshold (511 -> 512 MarkDispatched)!
	t.Run("default_511_to_512_dispatch_compaction_after_replacement", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		fixed := time.Now().UTC().Truncate(time.Second)
		st, err := OpenStateWithClock(statePath, func() time.Time { return fixed })
		if err != nil {
			t.Fatalf("OpenStateWithClock: %v", err)
		}
		defer func() { _ = st.Close() }()

		id70, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r70", "u1", 70, 200)
		if err != nil || !ok {
			t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
		}
		_ = st.MarkDispatched("bank", id70)
		_ = st.MarkCommitted("bank", id70)
		for i := 0; i < 507; i++ {
			if ok, err := st.CheckAndRecordVelocity("vel-svc", 1000); err != nil || !ok {
				t.Fatalf("velocity %d: ok=%v err=%v", i, ok, err)
			}
		}
		id20, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r20", "u1", 20, 200)
		if err != nil || !ok {
			t.Fatalf("reserve 20: ok=%v err=%v", ok, err)
		}
		if stats := st.WALStats(); stats.PendingOps != 511 {
			t.Fatalf("expected PendingOps=511 before dispatch compaction, got %d", stats.PendingOps)
		}

		origBytes, osBlocked := rotateOrReplace(t, walPath, true)
		if osBlocked {
			t.Log("branch=windows_ntfs_sharing_blocked: verifying 511->512 compaction still succeeds on intact WAL")
			if err := st.MarkDispatched("bank", id20); err != nil {
				t.Fatalf("expected healthy store after OS-blocked replace, got %v", err)
			}
			return
		}
		t.Log("branch=external_wal_replaced_detected_fail_closed")
		// Op #512 (MarkDispatched) triggers auto-compaction -> MUST fail closed and preserve replacement file!
		if err := st.MarkDispatched("bank", id20); err == nil {
			t.Fatal("V040-P1-01 REGRESSION: 511->512 auto-compaction MarkDispatched succeeded after WAL replacement")
		}
		if st.BrokenErr() == nil || !errors.Is(st.CheckWritable(), ErrStateBroken) {
			t.Fatalf("expected ErrStateBroken after compaction WAL replacement check, got %v", st.BrokenErr())
		}
		if got, err := os.ReadFile(walPath); err != nil || !bytes.Equal(got, origBytes) {
			t.Fatalf("V040-P1-01 REGRESSION: replacement WAL was deleted or mutated during failed compaction: err=%v", err)
		}
	})

	// Round 2 Section 3.1 Experiment A: ops-threshold, byte-threshold, Compact(), Close() after missing/replaced WAL!
	for _, replace := range []bool{false, true} {
		mode := "missing"
		if replace {
			mode = "replaced"
		}
		for _, op := range []string{"auto_ops", "auto_bytes", "manual_compact", "close"} {
			t.Run(op+"_"+mode, func(t *testing.T) {
				statePath := filepath.Join(t.TempDir(), "state.json")
				walPath := statePath + ".wal"
				st, err := OpenState(statePath)
				if err != nil {
					t.Fatalf("OpenState: %v", err)
				}
				switch op {
				case "auto_ops":
					st.SetCompactionThresholds(4, 1024*1024)
				case "auto_bytes":
					st.SetCompactionThresholds(512, 350) // 3 records (~310 bytes) stay in WAL, 4th triggers byte compaction
				}
				id, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 70, 200)
				if err != nil || !ok {
					t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
				}
				_ = st.MarkDispatched("bank", id)
				_ = st.MarkCommitted("bank", id)
				if st.WALStats().PendingOps == 0 {
					t.Fatalf("%s setup compacted too early", op)
				}

				origBytes, osBlocked := rotateOrReplace(t, walPath, replace)
				if osBlocked {
					t.Logf("branch=windows_ntfs_sharing_blocked (%s/%s): verifying intact WAL and healthy close", op, mode)
					if st.BrokenErr() != nil || st.DailySpendSnapshot("bank") != 70 {
						t.Fatalf("expected healthy store with spend=70 after OS-blocked %s/%s", op, mode)
					}
					if cerr := st.Close(); cerr != nil {
						t.Fatalf("expected clean Close after OS-blocked %s/%s: %v", op, mode, cerr)
					}
					return
				}
				t.Logf("branch=external_wal_%s_detected_fail_closed (%s)", mode, op)

				var opErr error
				switch op {
				case "auto_ops", "auto_bytes":
					_, _, _, opErr = st.ReserveDailySpendWithUnit("bank", "r2", "u1", 20, 200)
				case "manual_compact":
					opErr = st.Compact()
				case "close":
					opErr = st.Close()
				}
				if opErr == nil {
					t.Fatalf("V040-P1-01 REGRESSION (%s/%s): expected error after WAL %s", op, mode, mode)
				}
				if st.BrokenErr() == nil {
					t.Fatalf("expected BrokenErr set for %s/%s", op, mode)
				}
				if replace {
					if got, err := os.ReadFile(walPath); err != nil || !bytes.Equal(got, origBytes) {
						t.Fatalf("V040-P1-01 REGRESSION (%s/%s): replacement WAL deleted/mutated: err=%v", op, mode, err)
					}
				}
				if op == "close" {
					// Verify Close() still released the exclusive file lock even when compaction failed!
					_ = os.Remove(walPath)
					_ = os.Rename(walPath+".rotated", walPath)
					reopened, rerr := OpenState(statePath)
					if rerr != nil {
						t.Fatalf("expected lock released after failed Close(), got %v", rerr)
					}
					_ = reopened.Close()
				} else {
					_ = st.Close()
				}
			})
		}
	}

	// Unexpected WAL appearing while walOps==0 MUST fail closed and NEVER be deleted by Compact()!
	t.Run("unexpected_wal_while_walOps_zero_preserved", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		walPath := statePath + ".wal"
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		defer func() { _ = st.Close() }()
		_, _ = st.CheckAndRecordVelocity("bank", 10)
		if err := st.Compact(); err != nil {
			t.Fatalf("initial Compact: %v", err)
		}
		foreign := []byte("foreign-unexpected-wal\n")
		if err := os.WriteFile(walPath, foreign, 0o600); err != nil {
			t.Fatalf("plant foreign WAL: %v", err)
		}
		if err := st.Compact(); err == nil {
			t.Fatal("Compact() must fail closed when unexpected WAL exists while walOps=0")
		}
		if got, err := os.ReadFile(walPath); err != nil || !bytes.Equal(got, foreign) {
			t.Fatalf("unexpected WAL was deleted or mutated when walOps=0: err=%v", err)
		}
	})
}

type emptyResIDBackend struct {
	stubStateBackend
}

func (b *emptyResIDBackend) ReserveDailySpendWithUnit(service, _, _ string, amountMinor, dailyLimit int64) (string, int64, bool, error) {
	b.reserveCalls++
	if amountMinor > dailyLimit {
		return "", 0, false, nil
	}
	return "", amountMinor, true, nil // intentionally violates contract for amountMinor > 0
}

// TestV040R2P104AndP105NilStateBackendAndEmptyReservationID verifies that nil /
// typed-nil StateBackends fail closed with STATE_PERSISTENCE_ERROR (zero panic)
// and that positive-amount reservations returning an empty reservation ID are
// rejected fail-closed (closing V040-P1-04 and V040-P1-05).
func TestV040R2P104AndP105NilStateBackendAndEmptyReservationID(t *testing.T) {
	dailyCfg, err := Parse([]byte(`version: 1
services:
  - name: "bank-daily"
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
		t.Fatalf("Parse dailyCfg: %v", err)
	}
	velCfg, err := Parse([]byte(`version: 1
services:
  - name: "bank-vel"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/pay"
    methods: ["POST"]
    rules:
      max_requests_per_minute: 5
`))
	if err != nil {
		t.Fatalf("Parse velCfg: %v", err)
	}

	var nilStore *StateStore
	var nilStub *stubStateBackend
	backends := []struct {
		name string
		be   StateBackend
	}{
		{"untyped_nil", nil},
		{"typed_nil_StateStore", nilStore},
		{"typed_nil_custom", nilStub},
	}

	for _, tc := range backends {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckReloadLedgerCompatibility(dailyCfg, dailyCfg, tc.be); err == nil {
				t.Fatalf("CheckReloadLedgerCompatibility(dailyCfg, %s) expected error", tc.name)
			}
			if err := CheckReloadLedgerCompatibility(velCfg, velCfg, tc.be); err == nil {
				t.Fatalf("CheckReloadLedgerCompatibility(velCfg, %s) expected error", tc.name)
			}

			resDaily := NewEngine(dailyCfg, tc.be).EvaluateRequest(EvalInput{
				RequestID: "r-daily", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
				Path: "/v1/pay", Body: []byte(`{"amount":40}`),
			})
			if resDaily.Decision != DecisionDeny || !resDaily.StateError || resDaily.ReasonCode != "STATE_PERSISTENCE_ERROR" {
				t.Fatalf("daily nil backend expected STATE_PERSISTENCE_ERROR, got %+v", resDaily)
			}

			resVel := NewEngine(velCfg, tc.be).EvaluateRequest(EvalInput{
				RequestID: "r-vel", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
				Path: "/v1/pay",
			})
			if resVel.Decision != DecisionDeny || !resVel.StateError || resVel.ReasonCode != "STATE_PERSISTENCE_ERROR" {
				t.Fatalf("velocity nil backend expected STATE_PERSISTENCE_ERROR, got %+v", resVel)
			}
		})
	}

	// P1-05: positive amount with empty reservation ID MUST be rejected fail-closed!
	badBE := &emptyResIDBackend{}
	eng := NewEngine(dailyCfg, badBE)
	resPos := eng.EvaluateRequest(EvalInput{
		RequestID: "req-empty-id", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/pay", Body: []byte(`{"amount":40}`),
	})
	if resPos.Decision != DecisionDeny || !resPos.StateError || resPos.ReasonCode != "STATE_PERSISTENCE_ERROR" || !strings.Contains(resPos.Message, "req-empty-id") {
		t.Fatalf("V040-P1-05 REGRESSION: empty reservation ID on positive spend was not blocked: %+v", resPos)
	}
	// Zero amount with empty reservation ID remains legitimately allowed!
	resZero := eng.EvaluateRequest(EvalInput{
		RequestID: "req-zero", Method: "POST", Host: "api.bank.example.com", Port: 443, UseTLS: true,
		Path: "/v1/pay", Body: []byte(`{"amount":0}`),
	})
	if resZero.Decision != DecisionAllow {
		t.Fatalf("zero-amount reservation should remain allowed with empty resID, got %+v", resZero)
	}
}

// TestV040R2P202ClockRewindWALMatchesCompactedCheckpoint verifies that WAL
// replay mirrors online per-bucket rolling pruning so a clock rewind produces
// identical spend and velocity counts between pure WAL replay and compacted
// checkpoints (closing V040-P2-02).
func TestV040R2P202ClockRewindWALMatchesCompactedCheckpoint(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second)

	runScenario := func(t *testing.T, compactEveryOp bool) (spend int64, velAllowedAfterReopen bool) {
		t.Helper()
		statePath := filepath.Join(t.TempDir(), "state.json")
		cur := base
		st, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		st.now = func() time.Time { return cur }
		if compactEveryOp {
			st.SetCompactionThresholds(1, 1024*1024)
		}

		// Record old spend 70 at T-24h+30s and old velocity at T-30s.
		cur = base.Add(-24*time.Hour + 30*time.Second)
		id70, _, ok, err := st.ReserveDailySpendWithUnit("bank", "old-70", "u1", 70, 200)
		if err != nil || !ok {
			t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
		}
		_ = st.MarkDispatched("bank", id70)
		_ = st.MarkCommitted("bank", id70)

		cur = base.Add(-30 * time.Second)
		if ok, err := st.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
			t.Fatalf("old velocity: ok=%v err=%v", ok, err)
		}

		// Advance to T+31s: online writes prune old 70 (>24h old) and old velocity (>60s old).
		cur = base.Add(31 * time.Second)
		id40, _, ok, err := st.ReserveDailySpendWithUnit("bank", "new-40", "u1", 40, 200)
		if err != nil || !ok {
			t.Fatalf("reserve 40: ok=%v err=%v", ok, err)
		}
		_ = st.MarkDispatched("bank", id40)
		_ = st.MarkCommitted("bank", id40)
		if ok, err := st.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
			t.Fatalf("new velocity: ok=%v err=%v", ok, err)
		}

		if compactEveryOp {
			_ = st.Close()
		} else {
			abortWithoutCompactionForTest(st)
		}

		// Rewind wall clock back to T and reopen!
		reopened, err := OpenState(statePath)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = reopened.Close() }()
		reopened.now = func() time.Time { return base }

		gotSpend := reopened.DailySpendSnapshot("bank")
		// With maxPerMin=2 and 1 active velocity point, 2nd call MUST be allowed.
		okVel, err := reopened.CheckAndRecordVelocity("bank", 2)
		if err != nil {
			t.Fatalf("post-reopen velocity: %v", err)
		}
		return gotSpend, okVel
	}

	walSpend, walVelOK := runScenario(t, false)
	ckptSpend, ckptVelOK := runScenario(t, true)
	if walSpend != 40 || ckptSpend != 40 || !walVelOK || !ckptVelOK {
		t.Fatalf("V040-P2-02 REGRESSION: rewind divergence wal=(spend=%d velOK=%v) ckpt=(spend=%d velOK=%v), want (40, true)",
			walSpend, walVelOK, ckptSpend, ckptVelOK)
	}
}

// TestV040R2P301LegacyUpgradeSpendSeqHighWaterMark verifies that reservation
// sequence high-water marks never regress across legacy v0.3.0 upgrades,
// released reservations, or crash-discarded RESERVED WAL entries (closing V040-P3-01).
func TestV040R2P301LegacyUpgradeSpendSeqHighWaterMark(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	fixed := time.Now().UTC().Truncate(time.Second)
	fixedNano := fixed.UnixNano()

	// Seed v0.3.0 checkpoint without wal_epoch/wal_seq/last_spend_seq, holding suffix 987.
	legacyJSON := fmt.Sprintf(`{
  "version": 2,
  "spends": {
    "bank": [{"id":"bank-%d-987","status":"committed","ts":%d,"committed_at":%d,"amount_minor":17,"unit":"u1"}]
  }
}`, fixedNano, fixedNano, fixedNano)
	if err := os.WriteFile(statePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy state: %v", err)
	}

	st, err := OpenStateWithClock(statePath, func() time.Time { return fixed })
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}

	id988, _, ok, err := st.ReserveDailySpendWithUnit("bank", "r1", "u1", 10, 100)
	if err != nil || !ok {
		t.Fatalf("reserve 1: ok=%v err=%v", ok, err)
	}
	want988 := fmt.Sprintf("bank-%d-988", fixedNano)
	if id988 != want988 {
		t.Fatalf("expected first upgraded resID %q, got %q", want988, id988)
	}
	if err := st.ReleaseSpend("bank", id988); err != nil {
		t.Fatalf("ReleaseSpend: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen with identical frozen nanosecond clock -> MUST allocate 989, never reuse 988!
	st2, err := OpenStateWithClock(statePath, func() time.Time { return fixed })
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	id989, _, ok, err := st2.ReserveDailySpendWithUnit("bank", "r2", "u1", 10, 100)
	if err != nil || !ok {
		t.Fatalf("reserve 2: ok=%v err=%v", ok, err)
	}
	want989 := fmt.Sprintf("bank-%d-989", fixedNano)
	if id989 != want989 {
		t.Fatalf("V040-P3-01 REGRESSION: reused reservation ID %q (want %q)", id989, want989)
	}
	// Crash while 989 is RESERVED in WAL -> recovery discards 989 but MUST advance high-water mark to >= 989!
	abortWithoutCompactionForTest(st2)

	st3, err := OpenStateWithClock(statePath, func() time.Time { return fixed })
	if err != nil {
		t.Fatalf("reopen after crash: %v", err)
	}
	defer func() { _ = st3.Close() }()
	id990, _, ok, err := st3.ReserveDailySpendWithUnit("bank", "r3", "u1", 10, 100)
	if err != nil || !ok {
		t.Fatalf("reserve 3: ok=%v err=%v", ok, err)
	}
	want990 := fmt.Sprintf("bank-%d-990", fixedNano)
	if id990 != want990 {
		t.Fatalf("V040-P3-01 REGRESSION after crash discard: got %q want %q", id990, want990)
	}
}

// TestV040R3P202StartupPruneAndCrossBucketRewindConsistency reproduces Codex's
// Round 2 Section 3.2 Experiment A (startup pruning followed by clock rewind)
// and Experiment B (cross-bucket write at T+31s followed by clock rewind, with
// and without intermediate reopen), confirming identical spend/velocity counts
// and next-request decisions across live vs reopened and maxOps=1 vs 512.
func TestV040R3P202StartupPruneAndCrossBucketRewindConsistency(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Second)

	copySyncedMirror := func(t *testing.T, srcState, dstState string) {
		t.Helper()
		for _, suffix := range []string{"", ".wal"} {
			b, err := os.ReadFile(srcState + suffix)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatalf("read mirror %s: %v", srcState+suffix, err)
			}
			if err := os.WriteFile(dstState+suffix, b, 0o600); err != nil {
				t.Fatalf("write mirror %s: %v", dstState+suffix, err)
			}
		}
	}

	// Experiment A: checkpoint old 70 + vel, reopen at T+31s (pruned to 0/0),
	// rewind to T, commit 40 + vel, compare live vs reopened mirror at T!
	for _, maxOps := range []int{1, 512} {
		t.Run(fmt.Sprintf("startup_prune_then_rewind_maxOps=%d", maxOps), func(t *testing.T) {
			tmp := t.TempDir()
			statePath := filepath.Join(tmp, "state.json")
			cur := base
			nowFn := func() time.Time { return cur }

			seed, err := OpenStateWithClock(statePath, nowFn)
			if err != nil {
				t.Fatalf("seed OpenState: %v", err)
			}
			cur = base.Add(-24*time.Hour + 30*time.Second)
			id70, _, ok, err := seed.ReserveDailySpendWithUnit("bank", "old70", "u1", 70, 100)
			if err != nil || !ok {
				t.Fatalf("seed 70: ok=%v err=%v", ok, err)
			}
			_ = seed.MarkDispatched("bank", id70)
			_ = seed.MarkCommitted("bank", id70)
			cur = base.Add(-30 * time.Second)
			if ok, err := seed.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
				t.Fatalf("seed vel: ok=%v err=%v", ok, err)
			}
			if err := seed.Close(); err != nil {
				t.Fatalf("seed Close: %v", err)
			}

			// Reopen at T+31s: startup filters old 70 & vel -> MUST persist pruned checkpoint!
			cur = base.Add(31 * time.Second)
			live, err := OpenStateWithClock(statePath, nowFn)
			if err != nil {
				t.Fatalf("reopen at T+31s: %v", err)
			}
			live.SetCompactionThresholds(maxOps, 1024*1024)
			if got := live.DailySpendSnapshot("bank"); got != 0 {
				t.Fatalf("expected 0 spend after startup prune at T+31s, got %d", got)
			}

			// Rewind clock back to T, commit 40 + 1 velocity!
			cur = base
			id40, _, ok, err := live.ReserveDailySpendWithUnit("bank", "new40", "u1", 40, 100)
			if err != nil || !ok {
				t.Fatalf("reserve 40 at T: ok=%v err=%v", ok, err)
			}
			_ = live.MarkDispatched("bank", id40)
			_ = live.MarkCommitted("bank", id40)
			if ok, err := live.CheckAndRecordVelocity("bank", 1); err != nil || !ok {
				t.Fatalf("vel at T: ok=%v err=%v", ok, err)
			}

			// Mirror synced files to simulate abrupt crash and reopen at T!
			mirrorPath := filepath.Join(tmp, "mirror.json")
			copySyncedMirror(t, statePath, mirrorPath)
			reopened, err := OpenStateWithClock(mirrorPath, nowFn)
			if err != nil {
				t.Fatalf("reopen mirror at T: %v", err)
			}
			defer func() { _ = reopened.Close() }()
			defer func() { _ = live.Close() }()

			liveSpend := live.DailySpendSnapshot("bank")
			reopenSpend := reopened.DailySpendSnapshot("bank")
			if liveSpend != 40 || reopenSpend != 40 {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): spend live=%d reopened=%d want 40/40", maxOps, liveSpend, reopenSpend)
			}
			// Next $1 reserve MUST be allowed identically on both live and reopened (40+1 <= 100, NOT 110+1)!
			_, _, liveOK, err1 := live.ReserveDailySpendWithUnit("bank", "next1-live", "u1", 1, 100)
			_, _, reopenOK, err2 := reopened.ReserveDailySpendWithUnit("bank", "next1-reopen", "u1", 1, 100)
			if err1 != nil || err2 != nil || !liveOK || !reopenOK {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): next $1 live=(%v,%v) reopened=(%v,%v) want true/true", maxOps, liveOK, err1, reopenOK, err2)
			}
		})
	}

	// Experiment B: cross-bucket write to "other" at T+31s (with and without reopen at T+31s),
	// then rewind to T -> "bank" MUST consistently see 0 spend & allow 40 across maxOps=1 and 512!
	for _, withReopen := range []bool{false, true} {
		for _, maxOps := range []int{1, 512} {
			t.Run(fmt.Sprintf("cross_bucket_reopen=%v_maxOps=%d", withReopen, maxOps), func(t *testing.T) {
				tmp := t.TempDir()
				statePath := filepath.Join(tmp, "state.json")
				cur := base
				nowFn := func() time.Time { return cur }

				st, err := OpenStateWithClock(statePath, nowFn)
				if err != nil {
					t.Fatalf("OpenState: %v", err)
				}
				st.SetCompactionThresholds(maxOps, 1024*1024)

				cur = base.Add(-24*time.Hour + 30*time.Second)
				id70, _, ok, err := st.ReserveDailySpendWithUnit("bank", "old70", "u1", 70, 100)
				if err != nil || !ok {
					t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
				}
				_ = st.MarkDispatched("bank", id70)
				_ = st.MarkCommitted("bank", id70)
				cur = base.Add(-30 * time.Second)
				if ok, err := st.CheckAndRecordVelocity("bank", 2); err != nil || !ok {
					t.Fatalf("vel bank: ok=%v err=%v", ok, err)
				}

				cur = base.Add(31 * time.Second)
				if withReopen {
					if err := st.Close(); err != nil {
						t.Fatalf("Close before T+31s reopen: %v", err)
					}
					st, err = OpenStateWithClock(statePath, nowFn)
					if err != nil {
						t.Fatalf("reopen at T+31s: %v", err)
					}
					st.SetCompactionThresholds(maxOps, 1024*1024)
				}
				// Write ONLY to "other" bucket at T+31s.
				if ok, err := st.CheckAndRecordVelocity("other", 5); err != nil || !ok {
					t.Fatalf("vel other at T+31s: ok=%v err=%v", ok, err)
				}

				// Rewind back to T and mirror to test reopened instance too!
				cur = base
				mirrorPath := filepath.Join(tmp, "mirror.json")
				copySyncedMirror(t, statePath, mirrorPath)
				reopened, err := OpenStateWithClock(mirrorPath, nowFn)
				if err != nil {
					t.Fatalf("reopen mirror: %v", err)
				}
				defer func() { _ = reopened.Close() }()
				defer func() { _ = st.Close() }()

				if st.DailySpendSnapshot("bank") != 0 || reopened.DailySpendSnapshot("bank") != 0 {
					t.Fatalf("V040-P2-02 REGRESSION (reopen=%v maxOps=%d): expected bank=0/0, got live=%d reopened=%d",
						withReopen, maxOps, st.DailySpendSnapshot("bank"), reopened.DailySpendSnapshot("bank"))
				}
				_, _, liveOK, err1 := st.ReserveDailySpendWithUnit("bank", "r40-live", "u1", 40, 100)
				_, _, reopenOK, err2 := reopened.ReserveDailySpendWithUnit("bank", "r40-reopen", "u1", 40, 100)
				if err1 != nil || err2 != nil || !liveOK || !reopenOK {
					t.Fatalf("V040-P2-02 REGRESSION (reopen=%v maxOps=%d): $40 live=(%v,%v) reopened=(%v,%v) want true/true",
						withReopen, maxOps, liveOK, err1, reopenOK, err2)
				}
			})
		}
	}
}

// TestV040R4P202CleanCloseReadAndBindRewindConsistency closes all remaining
// Round 3 V040-P2-02 scenarios: clean Close() with PendingOps==0 (both default
// 512 threshold and threshold 1/4), read-only snapshots followed by rewind,
// spec rebinding relying on expiry followed by rewind (plus bind persistence
// fault rollback), and preservation of >24h RESERVED entries across Close().
func TestV040R4P202CleanCloseReadAndBindRewindConsistency(t *testing.T) {
	base := time.Unix(1795000000, 0).UTC()

	// 1. Exact Codex Round 3 Appendix A reproducer (maxOps=4, PendingOps==0, direct Close vs Compact+Close).
	t.Run("clean_close_public_threshold_4", func(t *testing.T) {
		for _, compact := range []bool{false, true} {
			p := filepath.Join(t.TempDir(), "state.json")
			now := base.Add(-24*time.Hour + 30*time.Second)
			clock := func() time.Time { return now }

			s, err := OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			s.SetCompactionThresholds(4, 0)
			id, _, ok, err := s.ReserveDailySpendWithUnit("a", "one", "U", 70, 100)
			if err != nil || !ok {
				t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
			}
			if err := s.MarkDispatched("a", id); err != nil {
				t.Fatalf("MarkDispatched: %v", err)
			}
			if err := s.MarkCommitted("a", id); err != nil {
				t.Fatalf("MarkCommitted: %v", err)
			}
			now = base.Add(-30 * time.Second)
			if ok, err := s.CheckAndRecordVelocity("v", 1); err != nil || !ok {
				t.Fatalf("vel: ok=%v err=%v", ok, err)
			}
			if s.WALStats().PendingOps != 0 {
				t.Fatalf("expected PendingOps=0 after 4th op, got %d", s.WALStats().PendingOps)
			}
			if err := s.Close(); err != nil {
				t.Fatalf("seed Close: %v", err)
			}

			s, err = OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("reopen before expiry: %v", err)
			}
			now = base.Add(31 * time.Second)
			if got := s.DailySpendSnapshot("a"); got != 0 {
				t.Fatalf("expected 0 at T+31s, got %d", got)
			}
			if compact {
				if err := s.Compact(); err != nil {
					t.Fatalf("Compact: %v", err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatalf("Close(compact=%v): %v", compact, err)
			}

			now = base
			r, err := OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("reopen at T: %v", err)
			}
			sum := r.DailySpendSnapshot("a")
			_, _, allowed, err := r.ReserveDailySpendWithUnit("a", "two", "U", 40, 100)
			if err != nil {
				t.Fatalf("reserve 40: %v", err)
			}
			rate, err := r.CheckAndRecordVelocity("v", 1)
			if err != nil {
				t.Fatalf("vel at T: %v", err)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("final Close: %v", err)
			}
			if sum != 0 || !allowed || !rate {
				t.Fatalf("V040-P2-02 REGRESSION (compact=%t): sum=%d allowed=%v rate=%v want 0/true/true", compact, sum, allowed, rate)
			}
		}
	})

	// 2. Exact Codex Round 3 Section 2.1 default 512-op checkpoint experiment (PendingOps==0, Compactions==1).
	t.Run("default_512_clean_close_vs_compact", func(t *testing.T) {
		tmp := t.TempDir()
		p1 := filepath.Join(tmp, "direct.json")
		p2 := filepath.Join(tmp, "compact.json")
		now := base.Add(-24*time.Hour + 30*time.Second)
		clock := func() time.Time { return now }

		s1, err := OpenStateWithClock(p1, clock)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		id, _, ok, err := s1.ReserveDailySpendWithUnit("a", "r70", "U", 70, 100)
		if err != nil || !ok {
			t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
		}
		_ = s1.MarkDispatched("a", id)
		_ = s1.MarkCommitted("a", id)
		now = base.Add(-30 * time.Second)
		for i := 0; i < 508; i++ {
			if ok, err := s1.CheckAndRecordVelocity("other", 1000); err != nil || !ok {
				t.Fatalf("other vel %d: ok=%v err=%v", i, ok, err)
			}
		}
		if ok, err := s1.CheckAndRecordVelocity("v", 1); err != nil || !ok {
			t.Fatalf("target vel: ok=%v err=%v", ok, err)
		}
		stats := s1.WALStats()
		if stats.Seq != 512 || stats.PendingOps != 0 || stats.Compactions != 1 {
			t.Fatalf("unexpected 512-op checkpoint stats: %+v", stats)
		}
		rawCkpt, err := os.ReadFile(p1)
		if err != nil {
			t.Fatalf("read checkpoint: %v", err)
		}
		if err := os.WriteFile(p2, rawCkpt, 0o600); err != nil {
			t.Fatalf("mirror checkpoint: %v", err)
		}
		s2, err := OpenStateWithClock(p2, clock)
		if err != nil {
			t.Fatalf("open mirror: %v", err)
		}

		// Advance to T+31s: both see 0; s1 closes directly, s2 calls Compact()+Close().
		now = base.Add(31 * time.Second)
		if s1.DailySpendSnapshot("a") != 0 || s2.DailySpendSnapshot("a") != 0 {
			t.Fatalf("expected 0 snapshots at T+31s, got s1=%d s2=%d", s1.DailySpendSnapshot("a"), s2.DailySpendSnapshot("a"))
		}
		if err := s1.Close(); err != nil {
			t.Fatalf("s1 direct Close: %v", err)
		}
		if err := s2.Compact(); err != nil {
			t.Fatalf("s2 Compact: %v", err)
		}
		if err := s2.Close(); err != nil {
			t.Fatalf("s2 Close: %v", err)
		}

		// Rewind to T and verify BOTH yield identical 0 / allowed / allowed!
		now = base
		for name, path := range map[string]string{"direct_close": p1, "compact_close": p2} {
			r, err := OpenStateWithClock(path, clock)
			if err != nil {
				t.Fatalf("reopen %s: %v", name, err)
			}
			sum := r.DailySpendSnapshot("a")
			_, _, allowed, err := r.ReserveDailySpendWithUnit("a", "r40", "U", 40, 100)
			if err != nil {
				t.Fatalf("%s reserve 40: %v", name, err)
			}
			rate, err := r.CheckAndRecordVelocity("v", 1)
			if err != nil {
				t.Fatalf("%s vel: %v", name, err)
			}
			_ = r.Close()
			if sum != 0 || !allowed || !rate {
				t.Fatalf("V040-P2-02 REGRESSION (%s default-512): sum=%d allowed=%v rate=%v want 0/true/true", name, sum, allowed, rate)
			}
		}
	})

	// 3. Threshold 1 vs 512 direct Close & read-only snapshot rewind (no writes before rewind).
	for _, maxOps := range []int{1, 512} {
		t.Run(fmt.Sprintf("readonly_and_direct_close_maxOps=%d", maxOps), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "state.json")
			now := base.Add(-24*time.Hour + 30*time.Second)
			clock := func() time.Time { return now }

			s, err := OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			s.SetCompactionThresholds(maxOps, 1024*1024)
			id, _, ok, err := s.ReserveDailySpendWithUnit("a", "r70", "U", 70, 100)
			if err != nil || !ok {
				t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
			}
			_ = s.MarkDispatched("a", id)
			_ = s.MarkCommitted("a", id)
			now = base.Add(-30 * time.Second)
			if ok, err := s.CheckAndRecordVelocity("v", 1); err != nil || !ok {
				t.Fatalf("vel: ok=%v err=%v", ok, err)
			}

			// Observe expiry at T+31s via read-only snapshots, then immediately rewind to T!
			now = base.Add(31 * time.Second)
			if s.DailySpendSnapshot("a") != 0 || s.ActiveSpendSnapshots()["a"] != 0 {
				t.Fatal("expected 0 snapshots at T+31s")
			}
			now = base
			if s.DailySpendSnapshot("a") != 0 || s.ActiveSpendSnapshots()["a"] != 0 {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): read-only snapshot regressed from 0 after rewind", maxOps)
			}
			// Direct Close() after observing expiry (even after clock rewound to T!) MUST persist pruning!
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			r, err := OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("reopen at T: %v", err)
			}
			defer func() { _ = r.Close() }()
			if got := r.DailySpendSnapshot("a"); got != 0 {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): reopened spend=%d want 0", maxOps, got)
			}
			if _, _, ok, err := r.ReserveDailySpendWithUnit("a", "r40", "U", 40, 100); err != nil || !ok {
				t.Fatalf("expected 40 allowed at T, got ok=%v err=%v", ok, err)
			}
			if ok, err := r.CheckAndRecordVelocity("v", 1); err != nil || !ok {
				t.Fatalf("expected vel allowed at T, got ok=%v err=%v", ok, err)
			}
		})
	}

	// 4. Spec rebinding relying on expiry (unit U -> unit V) survives rewind and restart; failed prune preserves old spec.
	for _, maxOps := range []int{1, 512} {
		t.Run(fmt.Sprintf("spec_bind_expiry_then_rewind_maxOps=%d", maxOps), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "state.json")
			now := base.Add(-24*time.Hour + 30*time.Second)
			clock := func() time.Time { return now }

			specU := map[string]ServiceLedgerSpec{
				"a": {HasDailyLimit: true, ScopeUnits: map[string]string{"a": "U"}},
			}
			specV := map[string]ServiceLedgerSpec{
				"a": {HasDailyLimit: true, ScopeUnits: map[string]string{"a": "V"}},
			}

			s, err := OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("OpenState: %v", err)
			}
			s.SetCompactionThresholds(maxOps, 1024*1024)
			if err := s.BindEnforcedSpecs(specU); err != nil {
				t.Fatalf("BindEnforcedSpecs(U): %v", err)
			}
			id, _, ok, err := s.ReserveDailySpendWithUnit("a", "r70", "U", 70, 100)
			if err != nil || !ok {
				t.Fatalf("reserve 70 under U: ok=%v err=%v", ok, err)
			}
			_ = s.MarkDispatched("a", id)
			_ = s.MarkCommitted("a", id)

			// At T+31s old U entry expires -> spec V becomes compatible and binds durably!
			now = base.Add(31 * time.Second)
			if err := s.CheckSpecsCompatibility(specV, nil); err != nil {
				t.Fatalf("CheckSpecsCompatibility(V) at T+31s: %v", err)
			}
			if err := s.BindEnforcedSpecs(specV); err != nil {
				t.Fatalf("BindEnforcedSpecs(V) at T+31s: %v", err)
			}

			// Rewind back to T: spec V MUST stay compatible, snapshot 0, and reserve 40 under V MUST succeed!
			now = base
			if err := s.CheckSpecsCompatibility(specV, nil); err != nil {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): CheckSpecsCompatibility(V) failed after rewind: %v", maxOps, err)
			}
			if got := s.DailySpendSnapshot("a"); got != 0 {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): snapshot=%d want 0 after bind+rewind", maxOps, got)
			}
			id40V, _, ok, err := s.ReserveDailySpendWithUnit("a", "r40-V", "V", 40, 100)
			if err != nil || !ok {
				t.Fatalf("V040-P2-02 REGRESSION (maxOps=%d): reserve 40 under V failed after rewind: ok=%v err=%v", maxOps, ok, err)
			}
			if err := s.MarkDispatched("a", id40V); err != nil {
				t.Fatalf("MarkDispatched V: %v", err)
			}
			if err := s.MarkCommitted("a", id40V); err != nil {
				t.Fatalf("MarkCommitted V: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			// Reopen at T: spec V STILL binds cleanly and carries the 40 under V!
			r, err := OpenStateWithClock(p, clock)
			if err != nil {
				t.Fatalf("reopen at T: %v", err)
			}
			defer func() { _ = r.Close() }()
			if err := r.BindEnforcedSpecs(specV); err != nil {
				t.Fatalf("reopened BindEnforcedSpecs(V) failed: %v", err)
			}
			if got := r.DailySpendSnapshot("a"); got != 40 {
				t.Fatalf("expected reopened V spend=40, got %d", got)
			}
		})
	}

	// 5. Failed persistence during bind pruning preserves previous activeSpecs (does not publish V).
	t.Run("bind_prune_failure_preserves_old_specs", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		now := base.Add(-24*time.Hour + 30*time.Second)
		clock := func() time.Time { return now }
		specU := map[string]ServiceLedgerSpec{"a": {HasDailyLimit: true, ScopeUnits: map[string]string{"a": "U"}}}
		specV := map[string]ServiceLedgerSpec{"a": {HasDailyLimit: true, ScopeUnits: map[string]string{"a": "V"}}}

		s, err := OpenStateWithClock(p, clock)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		defer func() { _ = s.Close() }()
		if err := s.BindEnforcedSpecs(specU); err != nil {
			t.Fatalf("bind U: %v", err)
		}
		id, _, _, _ := s.ReserveDailySpendWithUnit("a", "r70", "U", 70, 100)
		_ = s.MarkDispatched("a", id)
		_ = s.MarkCommitted("a", id)

		now = base.Add(31 * time.Second)
		s.persistHook = func(_ string, _ []byte) error {
			return errors.New("simulated bind prune disk failure")
		}
		if err := s.BindEnforcedSpecs(specV); err == nil {
			t.Fatal("expected BindEnforcedSpecs(V) to fail when prune persistence fails")
		}
		if s.activeUnits["a"] != "U" {
			t.Fatalf("failed bind overwrote active unit: got %q want U", s.activeUnits["a"])
		}
	})

	// 6. Pending RESERVED entry >24h is NEVER pruned by Close() (P0-01 preserved).
	t.Run("in_flight_reserved_not_pruned_by_close", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		now := base
		clock := func() time.Time { return now }

		s, err := OpenStateWithClock(p, clock)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		s.SetCompactionThresholds(1, 1024*1024)
		_, _, ok, err := s.ReserveDailySpendWithUnit("a", "hold-70", "U", 70, 100)
		if err != nil || !ok {
			t.Fatalf("reserve 70: ok=%v err=%v", ok, err)
		}
		now = base.Add(25 * time.Hour)
		if got := s.DailySpendSnapshot("a"); got != 70 {
			t.Fatalf("RESERVED entry past 24h must remain 70, got %d", got)
		}
		if _, _, ok, err := s.ReserveDailySpendWithUnit("a", "try-40", "U", 40, 100); err != nil || ok {
			t.Fatalf("40 must still be denied while RESERVED 70 pending past 24h: ok=%v err=%v", ok, err)
		}
		_ = s.Close()
	})
}
