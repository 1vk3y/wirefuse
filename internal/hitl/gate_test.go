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

	mockTG.mu.Lock()
	editedLen := len(mockTG.editedMsgs)
	mockTG.mu.Unlock()
	if editedLen != 2 {
		t.Fatalf("expected both chat cards to be edited after approval, got %d edits", editedLen)
	}

	// Sanity check MultiNotifier invokes all notifiers even when one fails.
	var called int
	mn := &MultiNotifier{
		Notifiers: []Notifier{
			NotifierFunc(func(context.Context, Ticket) error { called++; return errors.New("boom") }),
			NotifierFunc(func(context.Context, Ticket) error { called++; return nil }),
		},
	}
	if err := mn.Notify(context.Background(), Ticket{ID: "apr_x"}); err == nil || called != 2 {
		t.Fatalf("MultiNotifier expected 2 calls + error, got called=%d err=%v", called, err)
	}
	_ = bytes.NewReader(nil)
}

func TestHoldCancelWakesMultipleWaitersAndEmitsAudits(t *testing.T) {
	gate := NewGate(5*time.Second, "hold", nil)
	var mu sync.Mutex
	var events []string
	gate.SetAuditSink(func(ev string, _ Ticket) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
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
