package hitl

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAsyncSingleUseBindingAndReplayDefense(t *testing.T) {
	gate := NewGate(time.Minute, "async", nil)
	req := Request{
		Service:    "bank",
		Method:     "POST",
		Host:       "api.bank.test:443",
		Path:       "/v1/transfer",
		IntentHash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Payee:      "vendor_new",
	}

	// 1. First request returns Pending and mints a ticket.
	o1 := gate.Authorize(context.Background(), req)
	if !o1.Pending || o1.Approved || o1.Err != nil {
		t.Fatalf("expected pending outcome, got %+v", o1)
	}

	// 2. Duplicate async request with identical IntentHash deduplicates ticket.
	o2 := gate.Authorize(context.Background(), req)
	if !o2.Pending || o2.Ticket.ID != o1.Ticket.ID {
		t.Fatalf("expected deduplicated pending ticket %s, got %+v", o1.Ticket.ID, o2)
	}

	// 3. Approve ticket.
	approved, err := gate.Approve(o1.Ticket.ID, "ops-verified")
	if err != nil || approved.Status != StatusApproved {
		t.Fatalf("Approve failed: ticket=%+v err=%v", approved, err)
	}

	// 4. Tampered intent using approved ticket ID MUST fail closed.
	tampered := req
	tampered.IntentHash = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	tampered.ApprovalID = o1.Ticket.ID
	oTamper := gate.Authorize(context.Background(), tampered)
	if oTamper.Approved || !errors.Is(oTamper.Err, ErrIntentMismatch) {
		t.Fatalf("expected ErrIntentMismatch, got %+v", oTamper)
	}

	// 5. Exact intent consumes the grant atomically.
	exact := req
	exact.ApprovalID = o1.Ticket.ID
	oConsume := gate.Authorize(context.Background(), exact)
	if !oConsume.Approved || oConsume.Err != nil || oConsume.Ticket.Status != StatusConsumed {
		t.Fatalf("expected single-use consumption, got %+v", oConsume)
	}

	// 6. Replaying the same ticket ID MUST fail with ErrGrantConsumed.
	oReplay := gate.Authorize(context.Background(), exact)
	if oReplay.Approved || !errors.Is(oReplay.Err, ErrGrantConsumed) {
		t.Fatalf("expected ErrGrantConsumed on replay, got %+v", oReplay)
	}
}

func TestConcurrentSingleUseGrantConsumptionAtomicity(t *testing.T) {
	gate := NewGate(time.Minute, "async", nil)
	baseReq := Request{
		Service:    "bank",
		Method:     "POST",
		Host:       "api.bank.test:443",
		Path:       "/v1/transfer",
		IntentHash: "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
	}

	o := gate.Authorize(context.Background(), baseReq)
	if !o.Pending {
		t.Fatalf("expected pending ticket, got %+v", o)
	}
	if _, err := gate.Approve(o.Ticket.ID, "approved-once"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	const workers = 50
	var approvedCount atomic.Int32
	var start sync.WaitGroup
	start.Add(1)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(useExplicitID bool) {
			defer wg.Done()
			req := baseReq
			if useExplicitID {
				req.ApprovalID = o.Ticket.ID
			}
			start.Wait()
			out := gate.Authorize(context.Background(), req)
			if out.Approved {
				approvedCount.Add(1)
			}
		}(i%2 == 0)
	}
	start.Done()
	wg.Wait()

	if got := approvedCount.Load(); got != 1 {
		t.Fatalf("SINGLE-USE GRANT RACE! expected exactly 1 approved, got %d", got)
	}
}

func TestHoldModeDenyTimeoutAndContextCancel(t *testing.T) {
	t.Run("deny wakes held request", func(t *testing.T) {
		var gate *Gate
		gate = NewGate(5*time.Second, "hold", NotifierFunc(func(_ context.Context, tk Ticket) error {
			go func() {
				time.Sleep(15 * time.Millisecond)
				_, _ = gate.Deny(tk.ID, "rejected by finance")
			}()
			return nil
		}))
		out := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:deny000000000000000000000000000000000000000000000000000000000000",
		})
		if out.Approved || !errors.Is(out.Err, ErrApprovalDenied) {
			t.Fatalf("expected ErrApprovalDenied, got %+v", out)
		}
	})

	t.Run("timeout expires held request", func(t *testing.T) {
		gate := NewGate(40*time.Millisecond, "hold", nil)
		out := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:tout000000000000000000000000000000000000000000000000000000000000",
		})
		if out.Approved || !errors.Is(out.Err, ErrApprovalTimeout) {
			t.Fatalf("expected ErrApprovalTimeout, got %+v", out)
		}
	})

	t.Run("context cancel stops waiting", func(t *testing.T) {
		gate := NewGate(5*time.Second, "hold", nil)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		out := gate.Authorize(ctx, Request{
			Service:    "bank",
			IntentHash: "sha256:canc000000000000000000000000000000000000000000000000000000000000",
		})
		if out.Approved || !errors.Is(out.Err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %+v", out)
		}
	})
}

func TestGrantExpirationWithControlledClock(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	gate := NewGate(5*time.Minute, "async", nil)
	gate.now = func() time.Time { return now }

	req := Request{
		Service:    "bank",
		IntentHash: "sha256:exp0000000000000000000000000000000000000000000000000000000000000",
	}
	o := gate.Authorize(context.Background(), req)
	if _, err := gate.Approve(o.Ticket.ID, "ok"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// Advance clock past TTL -> approved ticket must expire!
	now = now.Add(6 * time.Minute)
	req.ApprovalID = o.Ticket.ID
	oExp := gate.Authorize(context.Background(), req)
	if oExp.Approved || !errors.Is(oExp.Err, ErrGrantExpired) {
		t.Fatalf("expected ErrGrantExpired after TTL, got %+v", oExp)
	}
}

func TestAdminHandlerAuthAndLifecycle(t *testing.T) {
	const adminToken = "super-secret-admin-token"
	gate := NewGate(time.Minute, "async", nil)
	gate.SetAdminToken(adminToken)

	srv := httptest.NewServer(gate.AdminHandler())
	defer srv.Close()

	o := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		Method:     "POST",
		Host:       "api.bank.test:443",
		Path:       "/v1/transfer",
		IntentHash: "sha256:adm0000000000000000000000000000000000000000000000000000000000000",
	})

	// 1. Missing auth -> 401
	resp, err := http.Get(srv.URL + "/v1/approvals")
	if err != nil {
		t.Fatalf("GET unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	doAuth := func(method, path, body string) (*http.Response, string) {
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do req: %v", err)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		return r, string(b)
	}

	// 2. List pending -> contains ticket ID
	rList, bList := doAuth(http.MethodGet, "/v1/approvals", "")
	if rList.StatusCode != http.StatusOK || !strings.Contains(bList, o.Ticket.ID) {
		t.Fatalf("expected 200 with ticket %s, got %d: %s", o.Ticket.ID, rList.StatusCode, bList)
	}

	// 3. Approve -> 200
	rApp, bApp := doAuth(http.MethodPost, "/v1/approvals/"+o.Ticket.ID+"/approve", `{"note":"cli approved"}`)
	if rApp.StatusCode != http.StatusOK || !strings.Contains(bApp, `"approved"`) {
		t.Fatalf("expected 200 approved, got %d: %s", rApp.StatusCode, bApp)
	}

	// 4. Second approve on same ticket -> 409 Conflict
	rDup, _ := doAuth(http.MethodPost, "/v1/approvals/"+o.Ticket.ID+"/approve", `{}`)
	if rDup.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on double approve, got %d", rDup.StatusCode)
	}

	// 5. Unknown action -> 404
	rUnk, _ := doAuth(http.MethodPost, "/v1/approvals/"+o.Ticket.ID+"/magic", `{}`)
	if rUnk.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown action, got %d", rUnk.StatusCode)
	}
}

func TestWebhookNotifierHMACSignature(t *testing.T) {
	const secret = "whsec_wirefuse_test"
	var gotBody []byte
	var gotSig string

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-WireFuse-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	wn := &WebhookNotifier{
		URL:    whSrv.URL,
		Secret: secret,
		Client: whSrv.Client(),
	}
	tk := Ticket{
		ID:         "apr_wh123",
		Service:    "bank",
		IntentHash: "sha256:wh00000000000000000000000000000000000000000000000000000000000000",
	}
	if err := wn.Notify(context.Background(), tk); err != nil {
		t.Fatalf("WebhookNotifier.Notify: %v", err)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("signature mismatch: got %q want %q", gotSig, wantSig)
	}

	var decoded Ticket
	if err := json.Unmarshal(gotBody, &decoded); err != nil || decoded.ID != tk.ID {
		t.Fatalf("unexpected webhook body: %s err=%v", string(gotBody), err)
	}

	// Upstream 500 returns error.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	wnFail := &WebhookNotifier{URL: failSrv.URL, Client: failSrv.Client()}
	if err := wnFail.Notify(context.Background(), tk); err == nil {
		t.Fatal("expected error when webhook returns 500")
	}
}

func TestTelegramRunGracefulCancelAndMultiChatSync(t *testing.T) {
	const botToken = "77777:MULTICHAT_TOKEN"
	mockTG := newMockTelegramServer(t, botToken)
	gate := NewGate(time.Minute, "async", nil)

	bot, err := NewTelegramBot(gate, TelegramConfig{
		Token:          botToken,
		AllowedChatIDs: []int64{101, 202},
		BaseURL:        mockTG.server.URL,
		PollTimeout:    time.Second,
		HTTPClient:     mockTG.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}
	gate.SetNotifier(bot)

	out := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		Method:     "POST",
		Host:       "api.bank.test:443",
		Path:       "/v1/transfer",
		IntentHash: "sha256:9999888877776666555544443333222211110000aaaabbbbccccddddeeeeffff",
	})
	if !out.Pending {
		t.Fatalf("expected pending ticket, got %+v", out)
	}

	// Verify both authorized chats received the approval card.
	mockTG.mu.Lock()
	sentLen := len(mockTG.sentMessages)
	mockTG.mu.Unlock()
	if sentLen != 2 {
		t.Fatalf("expected 2 sent messages across 2 chats, got %d", sentLen)
	}

	// Approve from chat 101 -> Run loop processes it and edits BOTH chat cards.
	mockTG.enqueue(tgUpdate{
		UpdateID: 10,
		CallbackQuery: &tgCallbackQuery{
			ID:      "cb_multi",
			From:    &tgUser{ID: 1, FirstName: "Ops"},
			Message: &tgMessage{MessageID: 101, Chat: tgChat{ID: 101}},
			Data:    "wf:approve:" + out.Ticket.ID + ":" + intentShortTag(out.Ticket.IntentHash),
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- bot.Run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tk, ok := gate.Get(out.Ticket.ID); ok && tk.Status == StatusApproved {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-runDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on Run shutdown, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TelegramBot.Run did not exit promptly after context cancel")
	}

	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mockTG.mu.Lock()
		n := len(mockTG.editedMsgs)
		mockTG.mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	bot.Close()
	mockTG.mu.Lock()
	editedLen := len(mockTG.editedMsgs)
	mockTG.mu.Unlock()
	if editedLen != 2 {
		t.Fatalf("expected both chat cards to be edited after approval, got %d edits", editedLen)
	}

	// Sanity check MultiNotifier invokes all notifiers concurrently even when one fails.
	var called atomic.Int32
	mn := &MultiNotifier{
		Notifiers: []Notifier{
			NotifierFunc(func(context.Context, Ticket) error { called.Add(1); return errors.New("boom") }),
			NotifierFunc(func(context.Context, Ticket) error { called.Add(1); return nil }),
		},
	}
	if err := mn.Notify(context.Background(), Ticket{ID: "apr_x"}); err == nil || called.Load() != 2 {
		t.Fatalf("MultiNotifier expected 2 calls + error, got called=%d err=%v", called.Load(), err)
	}
	_ = bytes.NewReader(nil)
}

func TestHoldCancelWakesMultipleWaitersAndEmitsAudits(t *testing.T) {
	gate := NewGate(5*time.Second, "hold", nil)
	var mu sync.Mutex
	var events []string
	gate.SetAuditSink(func(ev string, _ Ticket) error {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		return nil
	})

	ctx1, cancel1 := context.WithCancel(context.Background())
	req := Request{
		RequestID:  "req_multi_wait",
		Service:    "bank",
		IntentHash: "sha256:wait000000000000000000000000000000000000000000000000000000000000",
	}

	out1Ch := make(chan Outcome, 1)
	go func() {
		out1Ch <- gate.Authorize(ctx1, req)
	}()

	// Wait until pending ticket is created.
	var tkID string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if p := gate.ListPending(); len(p) == 1 {
			tkID = p[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tkID == "" {
		t.Fatal("expected pending ticket")
	}

	// Second waiter joins the exact same pending ticket by ApprovalID.
	out2Ch := make(chan Outcome, 1)
	go func() {
		r2 := req
		r2.ApprovalID = tkID
		out2Ch <- gate.Authorize(context.Background(), r2)
	}()
	time.Sleep(15 * time.Millisecond)

	// Cancelling waiter 1 transitions Pending -> Cancelled and closes done,
	// waking waiter 2 immediately (no lingering goroutine!).
	cancel1()

	for _, ch := range []chan Outcome{out1Ch, out2Ch} {
		select {
		case out := <-ch:
			if out.Approved || out.Err == nil {
				t.Fatalf("expected cancelled outcome, got %+v", out)
			}
		case <-time.After(time.Second):
			t.Fatal("second waiter hung after ticket cancellation (done channel not closed)")
		}
	}

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	joined := strings.Join(gotEvents, ",")
	if !strings.Contains(joined, "APPROVAL_CREATED") || !strings.Contains(joined, "APPROVAL_CANCELLED") {
		t.Fatalf("expected APPROVAL_CREATED and APPROVAL_CANCELLED audits, got %v", gotEvents)
	}
}

func TestTerminalHistoryEvictionAndPendingCap(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	gate := NewGate(5*time.Minute, "async", nil)
	gate.now = func() time.Time { return now }
	gate.maxPending = 3

	// Mint 3 pending tickets, deny all 3.
	for i := 0; i < 3; i++ {
		out := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:evict" + string(rune('a'+i)) + strings.Repeat("0", 58),
		})
		if !out.Pending {
			t.Fatalf("expected pending ticket %d", i)
		}
		if _, err := gate.Deny(out.Ticket.ID, "nope"); err != nil {
			t.Fatalf("Deny %d: %v", i, err)
		}
	}

	// Advance clock by 48 hours and trigger pruning -> both indexes must be empty!
	now = now.Add(48 * time.Hour)
	_ = gate.ListPending()
	byID, byIntent := gate.IndexSizes()
	if byID != 0 || byIntent != 0 {
		t.Fatalf("expected pruned terminal tickets (0, 0), got byID=%d byIntent=%d", byID, byIntent)
	}

	// Verify maxPending cap (3 pending allowed, 4th fails closed with ErrTooManyPending).
	for i := 0; i < 3; i++ {
		out := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:cap" + string(rune('a'+i)) + strings.Repeat("0", 60),
		})
		if !out.Pending {
			t.Fatalf("expected pending %d, got %+v", i, out)
		}
	}
	out4 := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:capz" + strings.Repeat("0", 60),
	})
	if !errors.Is(out4.Err, ErrTooManyPending) {
		t.Fatalf("expected ErrTooManyPending on 4th pending ticket, got %+v", out4)
	}
}

func TestAdminHandlerRejectsBadJSONAndOversizedBody(t *testing.T) {
	gate := NewGate(time.Minute, "async", nil)
	gate.SetAdminToken("tok123")
	srv := httptest.NewServer(gate.AdminHandler())
	defer srv.Close()

	o := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:badjson" + strings.Repeat("0", 57),
	})

	doPost := func(body string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/approvals/"+o.Ticket.ID+"/approve", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok123")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("doPost: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if st := doPost(`{invalid-json`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", st)
	}
	if st := doPost(`{"note":"` + strings.Repeat("x", maxAdminBodyBytes+1024) + `"}`); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized admin body, got %d", st)
	}
}

func TestApprovalAuditCompletesBeforeConsumeAndFailsClosed(t *testing.T) {
	gate := NewGate(5*time.Second, "hold", nil)
	auditEntered := make(chan struct{})
	releaseAudit := make(chan struct{})
	var auditFinished atomic.Bool

	gate.SetAuditSink(func(ev string, _ Ticket) error {
		if ev == "APPROVAL_APPROVED" {
			close(auditEntered)
			<-releaseAudit
			auditFinished.Store(true)
		}
		return nil
	})

	req := Request{Service: "bank", IntentHash: "sha256:ord" + strings.Repeat("0", 61)}
	outCh := make(chan Outcome, 1)
	go func() { outCh <- gate.Authorize(context.Background(), req) }()

	var tkID string
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if p := gate.ListPending(); len(p) == 1 {
			tkID = p[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if tkID == "" {
		t.Fatal("expected pending ticket")
	}

	approveDone := make(chan error, 1)
	go func() {
		_, err := gate.Approve(tkID, "ops")
		approveDone <- err
	}()

	<-auditEntered
	// While APPROVAL_APPROVED audit is still blocked, waiter MUST NOT wake/consume!
	select {
	case out := <-outCh:
		t.Fatalf("R-P1-04 REGRESSION: waiter consumed grant before approval audit completed: %+v", out)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseAudit)
	if err := <-approveDone; err != nil {
		t.Fatalf("Approve: %v", err)
	}
	out := <-outCh
	if !out.Approved || !auditFinished.Load() {
		t.Fatalf("expected Approved after audit completion, got %+v auditFinished=%v", out, auditFinished.Load())
	}

	// Failing AuditSink MUST prevent approval from taking effect.
	gateFail := NewGate(time.Minute, "async", nil)
	o := gateFail.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:audf" + strings.Repeat("0", 60)})
	gateFail.SetAuditSink(func(string, Ticket) error { return errors.New("disk full") })
	if _, err := gateFail.Approve(o.Ticket.ID, "ops"); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("expected ErrAuditFailed when audit sink errors, got %v", err)
	}
	got, _ := gateFail.Get(o.Ticket.ID)
	if got.Status != StatusPending {
		t.Fatalf("expected ticket to remain pending after failed audit, got %s", got.Status)
	}
}

func TestActiveCapCoversApprovedAndClosedGateAndAsyncNotifyBurst(t *testing.T) {
	gate := NewGate(time.Minute, "async", nil)
	gate.maxPending = 2
	gate.maxTerminal = 2

	// Approve 2 tickets without consuming -> 3rd Authorize MUST hit active capacity cap!
	for i := 0; i < 2; i++ {
		o := gate.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:act" + string(rune('a'+i)) + strings.Repeat("0", 60),
		})
		if !o.Pending {
			t.Fatalf("expected pending %d", i)
		}
		if _, err := gate.Approve(o.Ticket.ID, "ok"); err != nil {
			t.Fatalf("Approve %d: %v", i, err)
		}
	}
	o3 := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:actz" + strings.Repeat("0", 60),
	})
	if !errors.Is(o3.Err, ErrTooManyPending) {
		t.Fatalf("R-P1-05 REGRESSION: expected ErrTooManyPending when 2 approved tickets occupy active cap, got %+v", o3)
	}

	// Close() must reject subsequent Authorize calls.
	gate.Close()
	oClosed := gate.Authorize(context.Background(), Request{
		Service:    "bank",
		IntentHash: "sha256:cls" + strings.Repeat("0", 61),
	})
	if !errors.Is(oClosed.Err, ErrGateClosed) {
		t.Fatalf("expected ErrGateClosed after Gate.Close, got %+v", oClosed)
	}

	// Async notify pool with 1 worker + queue 1 delivers a 3-ticket burst without dropping.
	var delivered atomic.Int32
	gAsync := NewGate(time.Minute, "async", NotifierFunc(func(_ context.Context, _ Ticket) error {
		time.Sleep(15 * time.Millisecond)
		delivered.Add(1)
		return nil
	}))
	gAsync.EnableAsyncNotify(1, 1)
	for i := 0; i < 3; i++ {
		o := gAsync.Authorize(context.Background(), Request{
			Service:    "bank",
			IntentHash: "sha256:bst" + string(rune('a'+i)) + strings.Repeat("0", 60),
		})
		if !o.Pending {
			t.Fatalf("expected pending burst %d", i)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && delivered.Load() < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	gAsync.Close()
	if delivered.Load() != 3 || gAsync.DroppedNotifications() != 0 {
		t.Fatalf("expected 3/3 async notifications delivered with 0 drops, got delivered=%d drops=%d", delivered.Load(), gAsync.DroppedNotifications())
	}

	// Trailing JSON in AdminHandler rejected with 400.
	gAdmin := NewGate(time.Minute, "async", nil)
	gAdmin.SetAdminToken("tok")
	oa := gAdmin.Authorize(context.Background(), Request{Service: "bank", IntentHash: "sha256:trl" + strings.Repeat("0", 61)})
	srv := httptest.NewServer(gAdmin.AdminHandler())
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/approvals/"+oa.Ticket.ID+"/approve", strings.NewReader(`{"note":"ok"}{"junk":1}`))
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do trailing json: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON in AdminHandler, got %d", resp.StatusCode)
	}
}

func TestV040TicketSnapshotsDeepCopiedAcrossAllViews(t *testing.T) {
	gate := NewGate(5*time.Minute, "async", nil)
	defer gate.Close()

	origAmt := int64(80)
	origLedger := int64(88)
	var auditSnaps []Ticket
	gate.SetAuditSink(func(_ string, tk Ticket) error {
		auditSnaps = append(auditSnaps, tk)
		// Deliberately mutate caller-visible pointers inside AuditSink!
		if tk.AmountMinor != nil {
			*tk.AmountMinor = 777777
		}
		if tk.LedgerAmountMinor != nil {
			*tk.LedgerAmountMinor = 888888
		}
		return nil
	})
	var listenerSnaps []Ticket
	gate.AddDecisionListener(func(tk Ticket) {
		listenerSnaps = append(listenerSnaps, tk)
		if tk.LedgerAmountMinor != nil {
			*tk.LedgerAmountMinor = 999999
		}
	})

	out := gate.Authorize(context.Background(), Request{
		RequestID:         "req-snap-1",
		Service:           "fx-bank",
		Method:            "POST",
		Host:              "api.bank.test:443",
		Path:              "/v1/pay",
		IntentHash:        "sha256:snap" + strings.Repeat("a", 60),
		AmountMinor:       &origAmt,
		Currency:          "EUR",
		LedgerAmountMinor: &origLedger,
		LedgerCurrency:    "USD",
		FXRate:            "1.10",
	})
	if !out.Pending || out.Ticket.ID == "" {
		t.Fatalf("Authorize expected pending ticket, got %+v", out)
	}
	// Mutate caller input pointers and Authorize's returned snapshot pointers!
	origAmt = 1
	origLedger = 2
	*out.Ticket.AmountMinor = 3
	*out.Ticket.LedgerAmountMinor = 4

	peek1, ok := gate.Peek(out.Ticket.ID)
	if !ok {
		t.Fatal("Peek returned not found")
	}
	get1, ok := gate.Get(out.Ticket.ID)
	if !ok {
		t.Fatal("Get returned not found")
	}
	pending := gate.ListPending()
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending ticket, got %d", len(pending))
	}

	// Verify distinct pointer addresses across Authorize, Peek, Get, ListPending!
	if peek1.LedgerAmountMinor == out.Ticket.LedgerAmountMinor ||
		peek1.LedgerAmountMinor == get1.LedgerAmountMinor ||
		peek1.LedgerAmountMinor == pending[0].LedgerAmountMinor ||
		get1.LedgerAmountMinor == pending[0].LedgerAmountMinor {
		t.Fatal("V040 REGRESSION: exported Ticket snapshots alias the same LedgerAmountMinor pointer")
	}
	if *peek1.AmountMinor != 80 || *peek1.LedgerAmountMinor != 88 ||
		*get1.AmountMinor != 80 || *get1.LedgerAmountMinor != 88 ||
		*pending[0].AmountMinor != 80 || *pending[0].LedgerAmountMinor != 88 {
		t.Fatalf("snapshot mutation leaked into Gate internal state: peek=(%d,%d) get=(%d,%d) list=(%d,%d)",
			*peek1.AmountMinor, *peek1.LedgerAmountMinor,
			*get1.AmountMinor, *get1.LedgerAmountMinor,
			*pending[0].AmountMinor, *pending[0].LedgerAmountMinor)
	}

	// Mutate Peek/Get/ListPending pointers, then Approve and verify Approve & Listener still see clean (80, 88)!
	*peek1.LedgerAmountMinor = 111
	*get1.LedgerAmountMinor = 222
	*pending[0].LedgerAmountMinor = 333

	approved, err := gate.Approve(out.Ticket.ID, "ok")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if approved.ApprovedAt == nil || approved.DecidedAt == nil {
		t.Fatal("expected ApprovedAt and DecidedAt set on approved ticket")
	}
	if *approved.AmountMinor != 80 || *approved.LedgerAmountMinor != 88 {
		t.Fatalf("Approve saw mutated values: (%d, %d)", *approved.AmountMinor, *approved.LedgerAmountMinor)
	}
	// Mutating ApprovedAt on approved snapshot must not alter internal Gate state!
	*approved.ApprovedAt = time.Unix(0, 0)
	peek2, _ := gate.Peek(out.Ticket.ID)
	if peek2.ApprovedAt == nil || peek2.ApprovedAt.Equal(time.Unix(0, 0)) {
		t.Fatal("mutating ApprovedAt on returned Ticket leaked into Gate state")
	}
	if len(auditSnaps) < 2 || len(listenerSnaps) != 1 {
		t.Fatalf("expected >=2 audit snapshots and 1 listener snapshot, got %d / %d", len(auditSnaps), len(listenerSnaps))
	}

	// Verify MultiNotifier isolates each concurrent notifier with its own deep-copied Ticket.
	var mnAmt int64 = 500
	var mnLedger int64 = 550
	mnTime := time.Now().UTC()
	mn := &MultiNotifier{
		Notifiers: []Notifier{
			NotifierFunc(func(_ context.Context, tk Ticket) error {
				*tk.AmountMinor = 11
				*tk.LedgerAmountMinor = 22
				*tk.DecidedAt = time.Unix(1, 0)
				return nil
			}),
			NotifierFunc(func(_ context.Context, tk Ticket) error {
				if *tk.AmountMinor != 500 || *tk.LedgerAmountMinor != 550 {
					return errors.New("concurrent notifier observed mutated pointer fields")
				}
				*tk.AmountMinor = 33
				return nil
			}),
		},
	}
	if err := mn.Notify(context.Background(), Ticket{
		ID:                "mn-1",
		AmountMinor:       &mnAmt,
		LedgerAmountMinor: &mnLedger,
		DecidedAt:         &mnTime,
	}); err != nil {
		t.Fatalf("MultiNotifier isolation failed: %v", err)
	}
	if mnAmt != 500 || mnLedger != 550 || mnTime.Equal(time.Unix(1, 0)) {
		t.Fatalf("MultiNotifier mutated caller ticket pointers: amt=%d ledger=%d time=%v", mnAmt, mnLedger, mnTime)
	}
}

func TestV040ApprovalChannelInterfaceCompliance(t *testing.T) {
	gate := NewGate(time.Minute, "async", nil)
	defer gate.Close()

	tg, err := NewTelegramBot(gate, TelegramConfig{
		Token:          "123456:TESTTOKEN",
		AllowedChatIDs: []int64{1001},
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}
	defer tg.Close()

	sl, err := NewSlackBot(gate, SlackConfig{
		BotToken:          "xoxb-test",
		SigningSecret:     "sec-test",
		AllowedChannelIDs: []string{"C123"},
	})
	if err != nil {
		t.Fatalf("NewSlackBot: %v", err)
	}
	defer sl.Close()

	channels := []RunnableApprovalChannel{tg, sl}
	if channels[0].Name() != "telegram" || !channels[0].HasEventLoop() {
		t.Fatalf("unexpected Telegram ApprovalChannel metadata: name=%q loop=%v", channels[0].Name(), channels[0].HasEventLoop())
	}
	if channels[1].Name() != "slack" || channels[1].HasEventLoop() {
		t.Fatalf("unexpected Slack HTTP-only ApprovalChannel metadata: name=%q loop=%v", channels[1].Name(), channels[1].HasEventLoop())
	}
}
