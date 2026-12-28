package hitl

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockTelegramServer struct {
	t      *testing.T
	token  string
	server *httptest.Server

	mu            sync.Mutex
	sentMessages  []map[string]any
	editedMsgs    []map[string]any
	answeredCBs   []map[string]any
	queuedUpdates []tgUpdate
	pollOffsets   []int64
	nextMsgID     int64
	failNextCall  bool
}

func newMockTelegramServer(t *testing.T, token string) *mockTelegramServer {
	t.Helper()
	m := &mockTelegramServer{
		t:         t,
		token:     token,
		nextMsgID: 100,
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockTelegramServer) enqueue(u tgUpdate) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queuedUpdates = append(m.queuedUpdates, u)
}

func (m *mockTelegramServer) handle(w http.ResponseWriter, r *http.Request) {
	prefix := "/bot" + m.token + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":401,"description":"Unauthorized"}`))
		return
	}
	method := strings.TrimPrefix(r.URL.Path, prefix)
	raw, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(raw, &req)

	m.mu.Lock()
	if m.failNextCall {
		m.failNextCall = false
		m.mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":502,"description":"simulated upstream failure with ` + m.token + `"}`))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch method {
	case "sendMessage":
		m.nextMsgID++
		msgID := m.nextMsgID
		m.sentMessages = append(m.sentMessages, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"result": map[string]any{
				"message_id": msgID,
				"chat":       map[string]any{"id": req["chat_id"]},
			},
		})
	case "editMessageText":
		m.editedMsgs = append(m.editedMsgs, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{}})
	case "answerCallbackQuery":
		m.answeredCBs = append(m.answeredCBs, req)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
	case "getUpdates":
		var offset int64
		if f, ok := req["offset"].(float64); ok {
			offset = int64(f)
		}
		m.pollOffsets = append(m.pollOffsets, offset)
		var out []tgUpdate
		if offset == -1 {
			if len(m.queuedUpdates) > 0 {
				out = []tgUpdate{m.queuedUpdates[len(m.queuedUpdates)-1]}
				m.queuedUpdates = nil
			}
		} else {
			var remaining []tgUpdate
			for _, u := range m.queuedUpdates {
				if u.UpdateID >= offset {
					out = append(out, u)
				} else {
					remaining = append(remaining, u)
				}
			}
			m.queuedUpdates = remaining
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": out})
	default:
		m.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":404,"description":"unknown method"}`))
	}
}

func TestNewTelegramBotFailClosedValidation(t *testing.T) {
	g := NewGate(time.Minute, "hold", nil)

	if _, err := NewTelegramBot(nil, TelegramConfig{Token: "tok", AllowedChatIDs: []int64{1}}); err == nil {
		t.Fatal("expected error for nil gate")
	}
	if _, err := NewTelegramBot(g, TelegramConfig{AllowedChatIDs: []int64{1}}); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := NewTelegramBot(g, TelegramConfig{Token: "tok"}); err == nil {
		t.Fatal("expected fail-closed error when AllowedChatIDs is empty")
	}
	if _, err := NewTelegramBot(g, TelegramConfig{Token: "tok", AllowedChatIDs: []int64{0}}); err == nil {
		t.Fatal("expected error for zero chat ID")
	}
	if _, err := NewTelegramBot(g, TelegramConfig{Token: "tok", AllowedChatIDs: []int64{100}, AllowedUserIDs: []int64{-5}}); err == nil {
		t.Fatal("expected error for negative user ID")
	}
}

func TestParseIDList(t *testing.T) {
	ids, err := ParseIDList(" -1001234567890, 42 , 999 ")
	if err != nil {
		t.Fatalf("ParseIDList: %v", err)
	}
	if len(ids) != 3 || ids[0] != -1001234567890 || ids[1] != 42 || ids[2] != 999 {
		t.Fatalf("unexpected parsed IDs: %v", ids)
	}
	if _, err := ParseIDList("123,notanumber"); err == nil {
		t.Fatal("expected error on non-integer ID")
	}
}

func TestTelegramHoldModeInlineApproveAndCardUpdate(t *testing.T) {
	const botToken = "123456:TEST_SECRET_TELEGRAM_TOKEN"
	const adminChat int64 = -100999
	const adminUser int64 = 777

	mockTG := newMockTelegramServer(t, botToken)
	gate := NewGate(5*time.Second, "hold", nil)

	bot, err := NewTelegramBot(gate, TelegramConfig{
		Token:          botToken,
		AllowedChatIDs: []int64{adminChat},
		AllowedUserIDs: []int64{adminUser},
		BaseURL:        mockTG.server.URL,
		PollTimeout:    time.Second,
		HTTPClient:     mockTG.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}
	gate.SetNotifier(bot)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Launch hold-mode Authorize in background.
	amt := int64(25000)
	outcomeCh := make(chan Outcome, 1)
	go func() {
		outcomeCh <- gate.Authorize(ctx, Request{
			Service:       "bank-transfer",
			Method:        "POST",
			Host:          "api.bank.example.com:443",
			Path:          "/v1/transfer",
			IntentHash:    "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
			AmountMinor:   &amt,
			AmountDisplay: "250.00",
			Payee:         "vendor_<evil>&co",
			Currency:      "USD",
			Reason:        "amount 250.00 exceeds auto-allow threshold (100.00)",
		})
	}()

	// Wait until Notify delivers the card to Telegram.
	deadline := time.Now().Add(2 * time.Second)
	var sent map[string]any
	for time.Now().Before(deadline) {
		mockTG.mu.Lock()
		if len(mockTG.sentMessages) > 0 {
			sent = mockTG.sentMessages[0]
		}
		mockTG.mu.Unlock()
		if sent != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sent == nil {
		t.Fatal("expected Telegram sendMessage to be called")
	}

	// Verify HTML escaping against payee spoofing.
	cardText, _ := sent["text"].(string)
	if !strings.Contains(cardText, "vendor_&lt;evil&gt;&amp;co") {
		t.Fatalf("expected HTML-escaped payee in card text, got:\n%s", cardText)
	}

	// Extract callback_data from inline keyboard Approve button.
	rm := sent["reply_markup"].(map[string]any)
	rows := rm["inline_keyboard"].([]any)
	firstRow := rows[0].([]any)
	approveBtn := firstRow[0].(map[string]any)
	cbData := approveBtn["callback_data"].(string)
	if len(cbData) > 64 {
		t.Fatalf("callback_data %q exceeds Telegram 64-byte limit (%d bytes)", cbData, len(cbData))
	}

	// 1. Unauthorized user in same chat tries to click Approve -> must be rejected!
	mockTG.enqueue(tgUpdate{
		UpdateID: 1,
		CallbackQuery: &tgCallbackQuery{
			ID:      "cb_unauth_user",
			From:    &tgUser{ID: 99999, Username: "attacker"},
			Message: &tgMessage{MessageID: 101, Chat: tgChat{ID: adminChat}},
			Data:    cbData,
		},
	})
	// 2. Authorized user in unauthorized chat tries to click Approve -> must be rejected!
	mockTG.enqueue(tgUpdate{
		UpdateID: 2,
		CallbackQuery: &tgCallbackQuery{
			ID:      "cb_unauth_chat",
			From:    &tgUser{ID: adminUser, Username: "alice"},
			Message: &tgMessage{MessageID: 101, Chat: tgChat{ID: 55555}},
			Data:    cbData,
		},
	})
	// 3. Authorized user clicks tampered intent tag -> must be rejected!
	parts := strings.Split(cbData, ":")
	tamperedCB := strings.Join([]string{parts[0], parts[1], parts[2], "000000000000"}, ":")
	mockTG.enqueue(tgUpdate{
		UpdateID: 3,
		CallbackQuery: &tgCallbackQuery{
			ID:      "cb_tampered_intent",
			From:    &tgUser{ID: adminUser, Username: "alice"},
			Message: &tgMessage{MessageID: 101, Chat: tgChat{ID: adminChat}},
			Data:    tamperedCB,
		},
	})

	updates, err := bot.PollOnce(ctx)
	if err != nil || len(updates) != 3 {
		t.Fatalf("PollOnce(1): updates=%d err=%v", len(updates), err)
	}
	for _, u := range updates {
		bot.handleUpdate(ctx, u)
	}

	// Ensure request is STILL pending after all 3 attack attempts.
	select {
	case out := <-outcomeCh:
		t.Fatalf("unauthorized/tampered callbacks unexpectedly resolved gate: %+v", out)
	case <-time.After(30 * time.Millisecond):
	}

	// 4. Legitimate authorized operator clicks Approve -> gate wakes up and consumes grant!
	mockTG.enqueue(tgUpdate{
		UpdateID: 4,
		CallbackQuery: &tgCallbackQuery{
			ID:      "cb_legit_approve",
			From:    &tgUser{ID: adminUser, Username: "alice"},
			Message: &tgMessage{MessageID: 101, Chat: tgChat{ID: adminChat}},
			Data:    cbData,
		},
	})
	updates2, err := bot.PollOnce(ctx)
	if err != nil || len(updates2) != 1 {
		t.Fatalf("PollOnce(2): updates=%d err=%v", len(updates2), err)
	}
	bot.handleUpdate(ctx, updates2[0])

	select {
	case out := <-outcomeCh:
		if !out.Approved || out.Err != nil {
			t.Fatalf("expected Approved outcome, got %+v", out)
		}
		if !strings.Contains(out.Ticket.DecisionNote, "telegram:@alice") {
			t.Fatalf("expected actor identity in DecisionNote, got %q", out.Ticket.DecisionNote)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for hold-mode Authorize to resume")
	}

	// Verify card was edited asynchronously to remove buttons and show APPROVED status.
	editDeadline := time.Now().Add(2 * time.Second)
	var editedCount int
	var editedText string
	for time.Now().Before(editDeadline) {
		mockTG.mu.Lock()
		editedCount = len(mockTG.editedMsgs)
		if editedCount > 0 {
			editedText, _ = mockTG.editedMsgs[0]["text"].(string)
		}
		mockTG.mu.Unlock()
		if editedCount == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	bot.Close()
	if editedCount != 1 || !strings.Contains(editedText, "APPROVED") {
		t.Fatalf("expected card to be edited with APPROVED status, count=%d text=%q", editedCount, editedText)
	}
}

func TestTelegramCommandsAndDrainOldUpdates(t *testing.T) {
	const botToken = "99999:CMD_TOKEN_SECRET"
	const adminChat int64 = 4242

	mockTG := newMockTelegramServer(t, botToken)
	gate := NewGate(time.Minute, "async", nil)

	bot, err := NewTelegramBot(gate, TelegramConfig{
		Token:                  botToken,
		AllowedChatIDs:         []int64{adminChat},
		BaseURL:                mockTG.server.URL,
		PollTimeout:            time.Second,
		DrainOldUpdatesOnStart: true,
		HTTPClient:             mockTG.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}

	// Enqueue stale update BEFORE bot starts; DrainOldUpdatesOnStart must skip it!
	mockTG.enqueue(tgUpdate{
		UpdateID: 50,
		Message: &tgMessage{
			MessageID: 1,
			From:      &tgUser{ID: 100, Username: "ops"},
			Chat:      tgChat{ID: adminChat},
			Text:      "/approve apr_stale",
		},
	})
	if err := bot.drainOldUpdates(context.Background()); err != nil {
		t.Fatalf("drainOldUpdates: %v", err)
	}

	// Mint a real pending ticket in async mode.
	out := gate.Authorize(context.Background(), Request{
		Service:    "stripe",
		Method:     "POST",
		Host:       "api.stripe.com:443",
		Path:       "/v1/refunds",
		IntentHash: "sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
		Payee:      "ch_123",
	})
	if !out.Pending {
		t.Fatalf("expected pending ticket, got %+v", out)
	}

	// Enqueue /pending then /deny via message updates with IDs > 50.
	mockTG.enqueue(tgUpdate{
		UpdateID: 51,
		Message: &tgMessage{
			MessageID: 2,
			From:      &tgUser{ID: 100, Username: "ops"},
			Chat:      tgChat{ID: adminChat},
			Text:      "/pending@WireFuseBot",
		},
	})
	mockTG.enqueue(tgUpdate{
		UpdateID: 52,
		Message: &tgMessage{
			MessageID: 3,
			From:      &tgUser{ID: 100, Username: "ops"},
			Chat:      tgChat{ID: adminChat},
			Text:      "/deny " + out.Ticket.ID + " suspicious refund",
		},
	})

	updates, err := bot.PollOnce(context.Background())
	if err != nil || len(updates) != 2 {
		t.Fatalf("expected 2 fresh updates after drain, got %d err=%v", len(updates), err)
	}
	for _, u := range updates {
		bot.handleUpdate(context.Background(), u)
	}

	got, ok := gate.Get(out.Ticket.ID)
	if !ok || got.Status != StatusDenied {
		t.Fatalf("expected ticket %s to be denied, got ok=%v status=%s", out.Ticket.ID, ok, got.Status)
	}
	if !strings.Contains(got.DecisionNote, "suspicious refund") {
		t.Fatalf("expected operator note in DecisionNote, got %q", got.DecisionNote)
	}

	// Verify /pending output included the ticket ID.
	mockTG.mu.Lock()
	defer mockTG.mu.Unlock()
	if len(mockTG.sentMessages) < 2 {
		t.Fatalf("expected >= 2 reply messages, got %d", len(mockTG.sentMessages))
	}
	pendingText, _ := mockTG.sentMessages[0]["text"].(string)
	if !strings.Contains(pendingText, out.Ticket.ID) {
		t.Fatalf("expected /pending reply to list %s, got:\n%s", out.Ticket.ID, pendingText)
	}
}

func TestTelegramRedactsTokenInErrors(t *testing.T) {
	const botToken = "888888:SUPER_SENSITIVE_BOT_TOKEN"
	mockTG := newMockTelegramServer(t, botToken)
	mockTG.failNextCall = true

	gate := NewGate(time.Minute, "async", nil)
	bot, err := NewTelegramBot(gate, TelegramConfig{
		Token:          botToken,
		AllowedChatIDs: []int64{123},
		BaseURL:        mockTG.server.URL,
		HTTPClient:     mockTG.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}

	err = bot.Notify(context.Background(), Ticket{
		ID:         "apr_test123",
		Service:    "bank",
		Method:     "POST",
		Host:       "api.bank.test:443",
		Path:       "/v1/transfer",
		IntentHash: "sha256:abcdef0123456789",
		ExpiresAt:  time.Now().Add(time.Minute),
	})
	if err == nil {
		t.Fatal("expected error when Telegram API fails")
	}
	if strings.Contains(err.Error(), botToken) {
		t.Fatalf("CRITICAL: Telegram bot token leaked in error string: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "[REDACTED_TG_TOKEN]") {
		t.Fatalf("expected redacted token marker in error string: %s", err.Error())
	}

	// Also verify network-level *url.Error redacts the token!
	badBot, _ := NewTelegramBot(gate, TelegramConfig{
		Token:          botToken,
		AllowedChatIDs: []int64{123},
		BaseURL:        "http://127.0.0.1:1", // connection refused
	})
	netErr := badBot.Notify(context.Background(), Ticket{
		ID:         "apr_net",
		IntentHash: "sha256:1234567890abcdef",
		ExpiresAt:  time.Now().Add(time.Minute),
	})
	if netErr == nil {
		t.Fatal("expected network error")
	}
	if strings.Contains(netErr.Error(), botToken) {
		t.Fatalf("CRITICAL: Telegram bot token leaked in network error: %s", netErr.Error())
	}
}

func TestTelegramStartupDrainRetriesMultiChatSyncAndPagination(t *testing.T) {
	const botToken = "55555:RECHECK_TG_TOKEN"
	mockTG := newMockTelegramServer(t, botToken)
	mockTG.failNextCall = true // First drain getUpdates fails -> must retry!

	gate := NewGate(time.Minute, "async", nil)
	bot, err := NewTelegramBot(gate, TelegramConfig{
		Token:                  botToken,
		AllowedChatIDs:         []int64{1001, 1002},
		BaseURL:                mockTG.server.URL,
		PollTimeout:            200 * time.Millisecond,
		DrainOldUpdatesOnStart: true,
		HTTPClient:             mockTG.server.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelegramBot: %v", err)
	}

	// Verify failed drain does NOT falsely set drainedOnce=true.
	if err := bot.drainOldUpdates(context.Background()); err == nil {
		t.Fatal("expected first drainOldUpdates to fail")
	}
	if err := bot.drainOldUpdates(context.Background()); err != nil {
		t.Fatalf("expected second drainOldUpdates retry to succeed, got %v", err)
	}

	// Multi-chat race: approve ticket WHILE Notify is between chat 1001 and chat 1002.
	tk := Ticket{
		ID:            "apr_race_sync_1",
		Service:       "bank",
		Method:        "POST",
		Host:          "api.bank.test:443",
		Path:          "/v1/transfer",
		IntentHash:    "sha256:aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
		AmountDisplay: "250.00",
		Currency:      "USD",
		Status:        StatusPending,
		ExpiresAt:     time.Now().Add(time.Minute),
	}
	out := gate.Authorize(context.Background(), Request{
		Service:       tk.Service,
		Method:        tk.Method,
		Host:          tk.Host,
		Path:          tk.Path,
		IntentHash:    tk.IntentHash,
		AmountDisplay: tk.AmountDisplay,
		Currency:      tk.Currency,
	})
	tk = out.Ticket

	// Notify sends to 2 chats; immediately approve via gate (simulating CLI/other chat decision).
	if err := bot.Notify(context.Background(), tk); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if _, err := gate.Approve(tk.ID, "cli-operator"); err != nil {
		t.Fatalf("gate.Approve: %v", err)
	}
	// DecisionListener must have edited BOTH chat cards asynchronously!
	editDeadline := time.Now().Add(2 * time.Second)
	var edits int
	for time.Now().Before(editDeadline) {
		mockTG.mu.Lock()
		edits = len(mockTG.editedMsgs)
		mockTG.mu.Unlock()
		if edits == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	bot.Close()
	if edits != 2 {
		t.Fatalf("R-P1-07 REGRESSION: expected 2 editMessageText updates via DecisionListener, got %d", edits)
	}

	// Verify /pending paginates 50 tickets under Telegram's 4,096-character limit!
	gateMany := NewGate(time.Minute, "async", nil)
	for i := 0; i < 50; i++ {
		_ = gateMany.Authorize(context.Background(), Request{
			Service:       "bank-h2h-transfer",
			Method:        "POST",
			Host:          "api.bank.example.com:443",
			Path:          "/v1/transfer",
			IntentHash:    "sha256:" + strings.Repeat("a", 58) + strings.ReplaceAll(strings.TrimSpace(time.Duration(i).String()), "n", "0") + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)),
			AmountDisplay: "250.00",
			Currency:      "USD",
			Payee:         "vendor_long_name_for_pagination_check",
		})
	}
	pages := paginatePendingTelegram(gateMany.ListPending())
	if len(pages) < 2 {
		t.Fatalf("expected 50 pending tickets to paginate into >= 2 Telegram messages, got %d", len(pages))
	}
	for i, p := range pages {
		if len(p) > 4096 {
			t.Fatalf("R-P2-07 REGRESSION: page %d exceeds Telegram 4096-char limit (%d chars)", i, len(p))
		}
	}

	// Verify canceling context immediately interrupts a stalled outbound /help sendMessage!
	blockCh := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-blockCh
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(blockCh)
		slowSrv.Close()
	}()

	slowBot, err := NewTelegramBot(gate, TelegramConfig{
		Token:          botToken,
		AllowedChatIDs: []int64{1001},
		BaseURL:        slowSrv.URL,
		HTTPClient:     slowSrv.Client(),
	})
	if err != nil {
		t.Fatalf("slowBot: %v", err)
	}
	cmdCtx, cmdCancel := context.WithCancel(context.Background())
	cmdDone := make(chan struct{})
	go func() {
		defer close(cmdDone)
		slowBot.handleCommand(cmdCtx, &tgMessage{
			MessageID: 1,
			From:      &tgUser{ID: 1},
			Chat:      tgChat{ID: 1001},
			Text:      "/help",
		})
	}()
	time.Sleep(20 * time.Millisecond)
	cmdCancel()
	select {
	case <-cmdDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("R-P1-08 REGRESSION: handleCommand ignored context cancellation on slow outbound call")
	}
}
