package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTelegramBaseURL    = "https://api.telegram.org"
	defaultTelegramPollSec    = 25
	defaultTelegramAPITimeout = 10 * time.Second
	maxTrackedTelegramTickets = 512
	maxDeferredTelegramNotify = 256
	maxTelegramMessageChars   = 3800 // strictly below Telegram's 4,096-character sendMessage limit
	maxTelegramCardRetries    = 3
	tgCallbackPrefix          = "wf:"
	tgIntentTagLen            = 12
)

// TelegramConfig configures WireFuse's pure-stdlib Telegram Bot long-polling
// approval channel (no public IP or inbound webhook required).
type TelegramConfig struct {
	Token                  string
	AllowedChatIDs         []int64
	AllowedUserIDs         []int64
	BaseURL                string
	ProxyURL               string
	PollTimeout            time.Duration
	DrainOldUpdatesOnStart bool
	HTTPClient             *http.Client
	Logger                 *slog.Logger
}

type sentTelegramMsg struct {
	ChatID          int64
	MessageID       int64
	BaseText        string
	lastSyncVersion uint64
	syncAttempts    int
}

// TelegramBot delivers per-intent approval cards via Telegram and runs a
// long-polling loop to handle Inline Keyboard Approve/Deny buttons as well as
// /pending, /approve, and /deny commands.
type TelegramBot struct {
	gate         *Gate
	token        string
	baseURL      string
	allowedChats map[int64]struct{}
	chatOrder    []int64
	allowedUsers map[int64]struct{}
	pollTimeout  time.Duration
	drainOnStart bool
	apiClient    *http.Client
	pollClient   *http.Client
	logger       *slog.Logger

	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	closeOnce  sync.Once
	cardDone   chan struct{}
	readyCh    chan struct{}
	readyOnce  sync.Once

	cardCh          chan cardSyncTask
	deferredFlushCh chan []string
	cardWG          sync.WaitGroup
	deferredDropped atomic.Uint64

	mu               sync.Mutex
	sentByID         map[string][]sentTelegramMsg
	sentOrder        []string
	cardSyncInFlight map[string]bool
	lastOffset       int64
	drainedOnce      bool
	ready            bool
	deferredSet      map[string]struct{}
	deferredOrder    []string
}

// NewTelegramBot validates cfg (fail-closed) and constructs a TelegramBot
// bound to gate (automatically subscribing to gate decision events so cards
// stay synchronized across all chats and channels).
func NewTelegramBot(gate *Gate, cfg TelegramConfig) (*TelegramBot, error) {
	if gate == nil {
		return nil, errors.New("hitl/telegram: gate is required")
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, errors.New("hitl/telegram: bot token is required")
	}
	if len(cfg.AllowedChatIDs) == 0 {
		return nil, errors.New("hitl/telegram: at least one allowed chat ID is required (fail-closed)")
	}

	allowedChats := make(map[int64]struct{}, len(cfg.AllowedChatIDs))
	chatOrder := make([]int64, 0, len(cfg.AllowedChatIDs))
	for _, cid := range cfg.AllowedChatIDs {
		if cid == 0 {
			return nil, errors.New("hitl/telegram: chat ID cannot be 0")
		}
		if _, dup := allowedChats[cid]; !dup {
			allowedChats[cid] = struct{}{}
			chatOrder = append(chatOrder, cid)
		}
	}

	allowedUsers := make(map[int64]struct{}, len(cfg.AllowedUserIDs))
	for _, uid := range cfg.AllowedUserIDs {
		if uid <= 0 {
			return nil, fmt.Errorf("hitl/telegram: invalid allowed user ID %d", uid)
		}
		allowedUsers[uid] = struct{}{}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultTelegramBaseURL
	}

	pollTimeout := cfg.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultTelegramPollSec * time.Second
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	apiClient := cfg.HTTPClient
	pollClient := cfg.HTTPClient
	if apiClient == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if strings.TrimSpace(cfg.ProxyURL) != "" {
			pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
			if err != nil {
				return nil, fmt.Errorf("hitl/telegram: invalid proxy URL: %w", err)
			}
			transport.Proxy = http.ProxyURL(pu)
		}
		apiClient = &http.Client{
			Transport: transport,
			Timeout:   defaultTelegramAPITimeout,
		}
		pollClient = &http.Client{
			Transport: transport,
			Timeout:   pollTimeout + 15*time.Second,
		}
	}

	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	bot := &TelegramBot{
		gate:             gate,
		token:            token,
		baseURL:          baseURL,
		allowedChats:     allowedChats,
		chatOrder:        chatOrder,
		allowedUsers:     allowedUsers,
		pollTimeout:      pollTimeout,
		drainOnStart:     cfg.DrainOldUpdatesOnStart,
		apiClient:        apiClient,
		pollClient:       pollClient,
		logger:           logger,
		lifeCtx:          lifeCtx,
		lifeCancel:       lifeCancel,
		cardDone:         make(chan struct{}),
		readyCh:          make(chan struct{}),
		cardCh:           make(chan cardSyncTask, 128),
		deferredFlushCh:  make(chan []string, 1),
		sentByID:         make(map[string][]sentTelegramMsg),
		cardSyncInFlight: make(map[string]bool),
		ready:            !cfg.DrainOldUpdatesOnStart,
		deferredSet:      make(map[string]struct{}),
	}
	if !cfg.DrainOldUpdatesOnStart {
		bot.readyOnce.Do(func() { close(bot.readyCh) })
	}

	bot.cardWG.Add(2)
	go bot.cardSyncLoop()
	go bot.deferredFlushLoop()

	// Gate's DecisionListener is the SINGLE authoritative trigger for normal card sync
	// so each message ref for a ticket version never exceeds 4 attempts (fixes RC-P2-03 & V-P2-02).
	gate.AddDecisionListener(func(tk Ticket) {
		bot.enqueueCardUpdate(tk)
	})
	return bot, nil
}

func (b *TelegramBot) deferredFlushLoop() {
	defer b.cardWG.Done()
	for {
		select {
		case <-b.lifeCtx.Done():
			return
		case ids := <-b.deferredFlushCh:
			if b.lifeCtx.Err() != nil {
				return
			}
			b.flushDeferredTickets(b.lifeCtx, ids)
		}
	}
}

// DroppedDeferredNotifications returns the count of pre-Ready deferred
// approval notifications evicted due to bounded startup queue overflow (V-P2-03).
func (b *TelegramBot) DroppedDeferredNotifications() uint64 {
	return b.deferredDropped.Load()
}

func (b *TelegramBot) cardSyncLoop() {
	defer b.cardWG.Done()
	for {
		select {
		case <-b.lifeCtx.Done():
			return
		case task := <-b.cardCh:
			if b.lifeCtx.Err() != nil {
				return
			}
			tk := task.ticket
			if latest, ok := b.gate.Peek(tk.ID); ok {
				tk = latest
			}
			if tk.Status == StatusPending || tk.Status == "" {
				b.clearCardSyncInFlight(tk.ID)
				continue
			}
			failedAttempted, retryable := b.updateSentCards(b.lifeCtx, tk, formatTelegramStatusLine(tk))
			if failedAttempted == 0 && retryable > 0 && b.lifeCtx.Err() == nil {
				failedAttempted, retryable = b.updateSentCards(b.lifeCtx, tk, formatTelegramStatusLine(tk))
			}
			if retryable > 0 && b.lifeCtx.Err() == nil {
				shift := task.attempt
				if shift >= maxTelegramCardRetries {
					shift = maxTelegramCardRetries - 1
				}
				delay := time.Duration(150*(1<<shift)) * time.Millisecond
				nextTask := cardSyncTask{ticket: tk, attempt: task.attempt + 1}
				b.cardWG.Add(1)
				go func() {
					defer b.cardWG.Done()
					timer := time.NewTimer(delay)
					defer timer.Stop()
					select {
					case <-b.lifeCtx.Done():
						return
					case <-timer.C:
						select {
						case b.cardCh <- nextTask:
						case <-b.lifeCtx.Done():
						default:
							b.clearCardSyncInFlight(tk.ID)
						}
					}
				}()
			} else {
				b.clearCardSyncInFlight(tk.ID)
			}
		}
	}
}

func (b *TelegramBot) clearCardSyncInFlight(ticketID string) {
	b.mu.Lock()
	delete(b.cardSyncInFlight, ticketID)
	b.mu.Unlock()
}

func (b *TelegramBot) hasEligibleRefsLocked(ticketID string, ver uint64) bool {
	maxAttempts := 1 + maxTelegramCardRetries
	for _, ref := range b.sentByID[ticketID] {
		if ref.lastSyncVersion < ver || ref.syncAttempts < maxAttempts {
			return true
		}
	}
	return false
}

func (b *TelegramBot) enqueueCardUpdate(tk Ticket) {
	if tk.ID == "" || tk.Status == "" || tk.Status == StatusPending || b.lifeCtx.Err() != nil {
		return
	}
	b.mu.Lock()
	if !b.hasEligibleRefsLocked(tk.ID, tk.Version) || b.cardSyncInFlight[tk.ID] {
		b.mu.Unlock()
		return
	}
	b.cardSyncInFlight[tk.ID] = true
	b.mu.Unlock()

	select {
	case b.cardCh <- cardSyncTask{ticket: tk, attempt: 0}:
	default:
		b.clearCardSyncInFlight(tk.ID)
		b.logger.Warn("telegram: card update queue full; dropping update", "ticket_id", tk.ID)
	}
}

// Name identifies this ApprovalChannel implementation.
func (b *TelegramBot) Name() string { return "telegram" }

// HasEventLoop reports that TelegramBot runs a long-polling inbound loop.
func (b *TelegramBot) HasEventLoop() bool { return true }

// Ready returns a channel closed once startup initialization (including
// DrainOldUpdatesOnStart when enabled) has succeeded.
func (b *TelegramBot) Ready() <-chan struct{} {
	return b.readyCh
}

// Shutdown cancels Run() and all in-flight Telegram outbound API calls and
// waits up to ctx for background card/flush workers to exit cleanly (S-P2-01).
func (b *TelegramBot) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.closeOnce.Do(func() {
		b.lifeCancel()
		go func() {
			b.cardWG.Wait()
			close(b.cardDone)
		}()
	})
	select {
	case <-b.cardDone:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("hitl/telegram: shutdown timed out waiting for workers: %w", ctx.Err())
	}
}

// Close cancels Run() and all in-flight Telegram outbound API calls and waits
// for background card sync workers to exit cleanly.
func (b *TelegramBot) Close() {
	_ = b.Shutdown(context.Background())
}

// ParseIDList parses a comma-separated list of integer Telegram chat/user IDs.
func ParseIDList(raw string) ([]int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int64, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		id, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid integer ID %q: %w", p, err)
		}
		out = append(out, id)
	}
	return out, nil
}

// Notify sends a per-intent approval card with Approve / Deny inline buttons
// to every authorized Telegram chat. When DrainOldUpdatesOnStart is enabled and
// initial offset sync has not completed yet, Notify defers sending interactive
// cards into a bounded set and flushes only still-pending tickets after Ready()
// so new button clicks can never be discarded by startup drain (fixes RC-P1-03).
func (b *TelegramBot) Notify(ctx context.Context, ticket Ticket) error {
	b.mu.Lock()
	if !b.ready {
		droppedID := b.deferTicketLocked(ticket.ID)
		b.mu.Unlock()
		if droppedID != "" {
			b.deferredDropped.Add(1)
			b.logger.Warn("telegram: pre-ready deferred notification queue full; evicted oldest ticket",
				"dropped_ticket_id", droppedID, "new_ticket_id", ticket.ID)
			return fmt.Errorf("hitl/telegram: deferred startup notification queue full (evicted oldest ticket %s)", droppedID)
		}
		return nil
	}
	b.mu.Unlock()
	return b.sendTicketCards(ctx, ticket)
}

func (b *TelegramBot) deferTicketLocked(ticketID string) (evictedID string) {
	if ticketID == "" {
		return ""
	}
	if _, dup := b.deferredSet[ticketID]; dup {
		return ""
	}
	if len(b.deferredOrder) >= maxDeferredTelegramNotify {
		evictedID = b.deferredOrder[0]
		b.deferredOrder = b.deferredOrder[1:]
		delete(b.deferredSet, evictedID)
	}
	b.deferredSet[ticketID] = struct{}{}
	b.deferredOrder = append(b.deferredOrder, ticketID)
	return evictedID
}

func (b *TelegramBot) takeDeferredLocked() []string {
	if len(b.deferredOrder) == 0 {
		return nil
	}
	out := append([]string(nil), b.deferredOrder...)
	b.deferredOrder = nil
	b.deferredSet = make(map[string]struct{})
	return out
}

func (b *TelegramBot) flushDeferredTickets(ctx context.Context, ids []string) {
	for _, id := range ids {
		if ctx.Err() != nil || b.lifeCtx.Err() != nil {
			return
		}
		latest, ok := b.gate.Peek(id)
		if !ok || latest.Status != StatusPending || !b.gate.now().UTC().Before(latest.ExpiresAt) {
			// Skip tickets that already expired, cancelled, or were decided via CLI/UI/Slack.
			continue
		}
		if err := b.sendTicketCards(ctx, latest); err != nil {
			b.logger.Warn("telegram: deferred card delivery failed", "ticket_id", id, "err", b.redactErr(err))
		}
	}
}

func (b *TelegramBot) sendTicketCards(_ context.Context, ticket Ticket) error {
	text := formatTicketCard(ticket)
	intentTag := intentShortTag(ticket.IntentHash)
	markup := tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineKeyboardButton{
			{
				{
					Text:         "✅ Approve (Single-Use)",
					CallbackData: fmt.Sprintf("%sapprove:%s:%s", tgCallbackPrefix, ticket.ID, intentTag),
				},
				{
					Text:         "❌ Deny",
					CallbackData: fmt.Sprintf("%sdeny:%s:%s", tgCallbackPrefix, ticket.ID, intentTag),
				},
			},
		},
	}

	// Derive outbound timeout from service-scoped lifeCtx (respects Shutdown)
	// rather than short-lived HTTP request ctx.
	callCtx, cancel := context.WithTimeout(b.lifeCtx, defaultTelegramAPITimeout)
	defer cancel()

	var errs []error
	for _, chatID := range b.chatOrder {
		if callCtx.Err() != nil {
			errs = append(errs, callCtx.Err())
			break
		}
		var sent tgMessage
		err := b.callAPI(callCtx, b.apiClient, "sendMessage", map[string]any{
			"chat_id":                  chatID,
			"text":                     text,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
			"reply_markup":             markup,
		}, &sent)
		if err != nil {
			errs = append(errs, fmt.Errorf("chat %d: %w", chatID, err))
			continue
		}
		if sent.MessageID != 0 {
			b.trackSentMessages(ticket.ID, []sentTelegramMsg{{
				ChatID:    chatID,
				MessageID: sent.MessageID,
				BaseText:  text,
			}})
			// Re-check live ticket status immediately: if another chat/channel
			// already decided this ticket while we were sending, synchronize now!
			if latest, ok := b.gate.Peek(ticket.ID); ok && latest.Status != StatusPending {
				b.enqueueCardUpdate(latest)
			}
		}
	}
	return errors.Join(errs...)
}

// Run initializes the update offset (retrying with backoff if
// DrainOldUpdatesOnStart fails) and runs the long-polling loop until ctx is
// canceled or Close() is called.
func (b *TelegramBot) Run(ctx context.Context) error {
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	stopLifeBridge := context.AfterFunc(b.lifeCtx, runCancel)
	defer stopLifeBridge()

	if b.drainOnStart {
		backoff := time.Second
		for {
			if runCtx.Err() != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return context.Canceled
			}
			err := b.drainOldUpdates(runCtx)
			if err == nil {
				break
			}
			if runCtx.Err() != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return context.Canceled
			}
			b.logger.Warn("telegram: startup drain failed; retrying before polling", "backoff", backoff.String(), "err", b.redactErr(err))
			select {
			case <-time.After(backoff):
			case <-runCtx.Done():
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return context.Canceled
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
	b.readyOnce.Do(func() { close(b.readyCh) })

	backoff := time.Second
	for {
		if runCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return context.Canceled
		}
		updates, err := b.PollOnce(runCtx)
		if err != nil {
			if runCtx.Err() != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return context.Canceled
			}
			b.logger.Warn("telegram: getUpdates failed; retrying", "backoff", backoff.String(), "err", b.redactErr(err))
			select {
			case <-time.After(backoff):
			case <-runCtx.Done():
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return context.Canceled
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
			continue
		}
		backoff = time.Second
		for _, upd := range updates {
			if runCtx.Err() != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return context.Canceled
			}
			b.handleUpdate(runCtx, upd)
		}
	}
}

// PollOnce performs a single getUpdates call and advances the internal offset.
func (b *TelegramBot) PollOnce(ctx context.Context) ([]tgUpdate, error) {
	b.mu.Lock()
	offset := b.lastOffset
	b.mu.Unlock()

	timeoutSec := int(b.pollTimeout / time.Second)
	if timeoutSec < 0 {
		timeoutSec = 0
	}
	payload := map[string]any{
		"offset":          offset,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"callback_query", "message"},
	}

	var updates []tgUpdate
	if err := b.callAPI(ctx, b.pollClient, "getUpdates", payload, &updates); err != nil {
		return nil, err
	}
	if len(updates) > 0 {
		maxID := updates[len(updates)-1].UpdateID
		for _, u := range updates {
			if u.UpdateID > maxID {
				maxID = u.UpdateID
			}
		}
		b.mu.Lock()
		if maxID+1 > b.lastOffset {
			b.lastOffset = maxID + 1
		}
		b.mu.Unlock()
	}
	return updates, nil
}

func (b *TelegramBot) drainOldUpdates(ctx context.Context) error {
	b.mu.Lock()
	if b.drainedOnce {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()

	var updates []tgUpdate
	err := b.callAPI(ctx, b.apiClient, "getUpdates", map[string]any{
		"offset":          -1,
		"timeout":         0,
		"allowed_updates": []string{"callback_query", "message"},
	}, &updates)
	if err != nil {
		return err
	}

	b.mu.Lock()
	if len(updates) > 0 {
		maxID := updates[0].UpdateID
		for _, u := range updates[1:] {
			if u.UpdateID > maxID {
				maxID = u.UpdateID
			}
		}
		if maxID+1 > b.lastOffset {
			b.lastOffset = maxID + 1
		}
	}
	// Only mark drainedOnce and ready AFTER the API call succeeded (fixes R-P1-06 & RC-P1-03).
	b.drainedOnce = true
	b.ready = true
	deferred := b.takeDeferredLocked()
	b.mu.Unlock()

	b.readyOnce.Do(func() { close(b.readyCh) })
	// Dispatch deferred card delivery asynchronously on the lifecycle-managed
	// background flusher so slow sendMessage calls never block Run() from starting
	// long-polling immediately after Ready() (fixes V-P2-03).
	if len(deferred) > 0 {
		select {
		case b.deferredFlushCh <- deferred:
		case <-b.lifeCtx.Done():
		}
	}
	return nil
}

func (b *TelegramBot) handleUpdate(ctx context.Context, upd tgUpdate) {
	if upd.CallbackQuery != nil {
		b.handleCallbackQuery(ctx, upd.CallbackQuery)
		return
	}
	if upd.Message != nil && strings.TrimSpace(upd.Message.Text) != "" {
		b.handleCommand(ctx, upd.Message)
	}
}

func (b *TelegramBot) handleCallbackQuery(ctx context.Context, cq *tgCallbackQuery) {
	if cq.Message == nil || cq.From == nil {
		return
	}
	chatID := cq.Message.Chat.ID
	userID := cq.From.ID
	if !b.isAuthorized(chatID, userID) {
		b.logger.Warn("telegram: rejected unauthorized callback", "chat_id", chatID, "user_id", userID)
		_ = b.answerCallback(ctx, cq.ID, "Unauthorized WireFuse operator.", true)
		return
	}

	action, ticketID, intentTag, ok := parseCallbackData(cq.Data)
	if !ok {
		_ = b.answerCallback(ctx, cq.ID, "Unrecognized approval action.", true)
		return
	}

	existing, found := b.gate.Get(ticketID)
	if !found {
		_ = b.answerCallback(ctx, cq.ID, "Ticket not found or already pruned.", true)
		return
	}
	if intentShortTag(existing.IntentHash) != intentTag {
		b.logger.Warn("telegram: callback intent hash tag mismatch", "ticket_id", ticketID, "chat_id", chatID, "user_id", userID)
		_ = b.answerCallback(ctx, cq.ID, "Intent hash mismatch — action rejected.", true)
		return
	}

	actor := formatTelegramActor(cq.From, chatID)
	var (
		t   Ticket
		err error
	)
	switch action {
	case "approve":
		t, err = b.gate.Approve(ticketID, actor)
	case "deny":
		t, err = b.gate.Deny(ticketID, actor)
	default:
		_ = b.answerCallback(ctx, cq.ID, "Unsupported action.", true)
		return
	}

	if err != nil {
		statusMsg := fmt.Sprintf("Ticket %s is already %s.", ticketID, t.Status)
		if t.Status == "" || t.Status == StatusPending {
			statusMsg = "Action failed: " + err.Error()
		}
		_ = b.answerCallback(ctx, cq.ID, statusMsg, true)
		// NEVER overwrite card with StatusPending when another decision is in progress (F-P1-07).
		if t.Status != "" && t.Status != StatusPending {
			b.enqueueCardUpdate(t)
		}
		return
	}

	if action == "approve" {
		_ = b.answerCallback(ctx, cq.ID, "Approved single-use intent "+ticketID, false)
	} else {
		_ = b.answerCallback(ctx, cq.ID, "Denied intent "+ticketID, false)
	}
}

func (b *TelegramBot) handleCommand(ctx context.Context, msg *tgMessage) {
	if msg.From == nil {
		return
	}
	chatID := msg.Chat.ID
	userID := msg.From.ID
	if !b.isAuthorized(chatID, userID) {
		b.logger.Warn("telegram: rejected unauthorized command", "chat_id", chatID, "user_id", userID)
		return
	}

	fields := strings.Fields(strings.TrimSpace(msg.Text))
	if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
		return
	}
	cmd := strings.ToLower(fields[0])
	if at := strings.IndexByte(cmd, '@'); at > 0 {
		cmd = cmd[:at]
	}

	switch cmd {
	case "/pending":
		pending := b.gate.ListPending()
		if len(pending) == 0 {
			if err := b.sendSimpleText(ctx, chatID, "No pending WireFuse approval tickets."); err != nil {
				b.logger.Warn("telegram: send /pending reply failed", "chat_id", chatID, "err", b.redactErr(err))
			}
			return
		}
		sort.Slice(pending, func(i, j int) bool {
			return pending[i].CreatedAt.Before(pending[j].CreatedAt)
		})
		for _, page := range paginatePendingTelegram(pending) {
			if err := b.sendSimpleText(ctx, chatID, page); err != nil {
				b.logger.Warn("telegram: send /pending page failed", "chat_id", chatID, "err", b.redactErr(err))
				return
			}
		}

	case "/approve", "/deny":
		if len(fields) < 2 {
			_ = b.sendSimpleText(ctx, chatID, fmt.Sprintf("Usage: <code>%s &lt;ticket_id&gt; [note]</code>", cmd))
			return
		}
		ticketID := strings.TrimSpace(fields[1])
		actor := formatTelegramActor(msg.From, chatID)
		if len(fields) > 2 {
			actor += ": " + strings.Join(fields[2:], " ")
		}
		var (
			t   Ticket
			err error
		)
		if cmd == "/approve" {
			t, err = b.gate.Approve(ticketID, actor)
		} else {
			t, err = b.gate.Deny(ticketID, actor)
		}
		if err != nil {
			_ = b.sendSimpleText(ctx, chatID, "❌ "+html.EscapeString(err.Error()))
			return
		}
		if cmd == "/approve" {
			_ = b.sendSimpleText(ctx, chatID, fmt.Sprintf("✅ Approved single-use ticket <code>%s</code> (intent <code>%s</code>).", html.EscapeString(t.ID), html.EscapeString(shortHash(t.IntentHash))))
		} else {
			_ = b.sendSimpleText(ctx, chatID, fmt.Sprintf("❌ Denied ticket <code>%s</code>.", html.EscapeString(t.ID)))
		}

	case "/start", "/help":
		if err := b.sendSimpleText(ctx, chatID,
			"<b>WireFuse Remote Approval Bot</b>\n"+
				"• Tap inline buttons on approval cards to approve/deny one exact intent.\n"+
				"• <code>/pending</code> — list pending tickets\n"+
				"• <code>/approve &lt;ticket_id&gt; [note]</code> — approve one ticket\n"+
				"• <code>/deny &lt;ticket_id&gt; [note]</code> — deny one ticket"); err != nil {
			b.logger.Warn("telegram: send /help reply failed", "chat_id", chatID, "err", b.redactErr(err))
		}
	}
}

func paginatePendingTelegram(pending []Ticket) []string {
	header := fmt.Sprintf("<b>Pending WireFuse Approvals (%d)</b>\n", len(pending))
	var pages []string
	var cur strings.Builder
	cur.WriteString(header)

	for _, t := range pending {
		var line strings.Builder
		line.WriteString(fmt.Sprintf("\n• <code>%s</code> | %s | %s %s%s",
			escapeAndCapHTML(t.ID, 64),
			escapeAndCapHTML(t.Service, 64),
			escapeAndCapHTML(t.Method, 16),
			escapeAndCapHTML(t.Host, 96),
			escapeAndCapHTML(t.Path, 160)))
		if t.AgentID != "" {
			line.WriteString(" | agent=" + escapeAndCapHTML(t.AgentID, 64))
		}
		if t.AmountDisplay != "" {
			line.WriteString(" | amt=" + escapeAndCapHTML(FormatAmountWithCurrency(t.AmountDisplay, t.Currency), 96))
		}
		if t.Payee != "" {
			line.WriteString(" | payee=" + escapeAndCapHTML(t.Payee, 96))
		}
		line.WriteString(fmt.Sprintf(" | intent=<code>%s</code>", escapeAndCapHTML(shortHash(t.IntentHash), 32)))

		entry := line.String()
		if len([]rune(cur.String()))+len([]rune(entry)) > maxTelegramMessageChars && cur.Len() > len(header) {
			pages = append(pages, cur.String())
			cur.Reset()
			cur.WriteString("<b>Pending WireFuse Approvals (cont.)</b>\n")
		}
		cur.WriteString(entry)
	}
	if cur.Len() > 0 {
		pages = append(pages, cur.String())
	}
	return pages
}

func (b *TelegramBot) isAuthorized(chatID, userID int64) bool {
	if _, ok := b.allowedChats[chatID]; !ok {
		return false
	}
	if len(b.allowedUsers) > 0 {
		if _, ok := b.allowedUsers[userID]; !ok {
			return false
		}
	}
	return true
}

func (b *TelegramBot) answerCallback(ctx context.Context, callbackID, text string, showAlert bool) error {
	callCtx, cancel := context.WithTimeout(ctx, defaultTelegramAPITimeout)
	defer cancel()
	return b.callAPI(callCtx, b.apiClient, "answerCallbackQuery", map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
		"show_alert":        showAlert,
	}, nil)
}

func (b *TelegramBot) sendSimpleText(ctx context.Context, chatID int64, htmlText string) error {
	callCtx, cancel := context.WithTimeout(ctx, defaultTelegramAPITimeout)
	defer cancel()
	return b.callAPI(callCtx, b.apiClient, "sendMessage", map[string]any{
		"chat_id":                  chatID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}, nil)
}

func (b *TelegramBot) updateSentCards(ctx context.Context, ticket Ticket, statusLine string) (failedAttempted int, retryableRemaining int) {
	maxAttempts := 1 + maxTelegramCardRetries
	b.mu.Lock()
	cur := b.sentByID[ticket.ID]
	var toAttempt []sentTelegramMsg
	for i := range cur {
		if cur[i].lastSyncVersion < ticket.Version {
			cur[i].lastSyncVersion = ticket.Version
			cur[i].syncAttempts = 0
		}
		if cur[i].syncAttempts < maxAttempts {
			cur[i].syncAttempts++
			toAttempt = append(toAttempt, cur[i])
		}
	}
	b.mu.Unlock()

	if len(toAttempt) == 0 {
		return 0, 0
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultTelegramAPITimeout)
	defer cancel()

	type tgMsgKey struct {
		chatID int64
		msgID  int64
	}
	succeeded := make(map[tgMsgKey]struct{}, len(toAttempt))
	for _, ref := range toAttempt {
		updated := ref.BaseText + "\n\n" + statusLine
		err := b.callAPI(callCtx, b.apiClient, "editMessageText", map[string]any{
			"chat_id":                  ref.ChatID,
			"message_id":               ref.MessageID,
			"text":                     updated,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}, nil)
		if err != nil {
			b.logger.Warn("telegram: editMessageText failed", "ticket_id", ticket.ID, "chat_id", ref.ChatID, "attempt", ref.syncAttempts, "err", b.redactErr(err))
			failedAttempted++
		} else {
			succeeded[tgMsgKey{chatID: ref.ChatID, msgID: ref.MessageID}] = struct{}{}
		}
	}

	b.mu.Lock()
	latest := b.sentByID[ticket.ID]
	var kept []sentTelegramMsg
	for _, item := range latest {
		if _, ok := succeeded[tgMsgKey{chatID: item.ChatID, msgID: item.MessageID}]; ok {
			continue
		}
		kept = append(kept, item)
		if item.lastSyncVersion < ticket.Version || item.syncAttempts < maxAttempts {
			retryableRemaining++
		}
	}
	if len(kept) == 0 {
		delete(b.sentByID, ticket.ID)
	} else {
		b.sentByID[ticket.ID] = kept
	}
	b.mu.Unlock()
	return failedAttempted, retryableRemaining
}

func (b *TelegramBot) trackSentMessages(ticketID string, refs []sentTelegramMsg) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.sentByID[ticketID]; !exists {
		b.sentOrder = append(b.sentOrder, ticketID)
	}
	b.sentByID[ticketID] = append(b.sentByID[ticketID], refs...)
	for len(b.sentOrder) > maxTrackedTelegramTickets {
		oldest := b.sentOrder[0]
		b.sentOrder = b.sentOrder[1:]
		delete(b.sentByID, oldest)
	}
}

func (b *TelegramBot) callAPI(ctx context.Context, client *http.Client, method string, payload any, out any) error {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("hitl/telegram: marshal %s: %w", method, err)
	}
	endpoint := fmt.Sprintf("%s/bot%s/%s", b.baseURL, b.token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("hitl/telegram: build %s request: %s", method, b.redactString(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("hitl/telegram: call %s: %s", method, b.redactString(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := readBoundedHTTPBody(resp.Body, 4<<20)
	if err != nil {
		return fmt.Errorf("hitl/telegram: read %s response: %s", method, b.redactString(err.Error()))
	}

	var envelope struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		ErrorCode   int             `json:"error_code"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("hitl/telegram: decode %s response (HTTP %d): %w", method, resp.StatusCode, err)
	}
	if !envelope.OK {
		return fmt.Errorf("hitl/telegram: %s rejected (code=%d): %s", method, envelope.ErrorCode, b.redactString(envelope.Description))
	}
	if out != nil && len(envelope.Result) > 0 {
		if err := json.Unmarshal(envelope.Result, out); err != nil {
			return fmt.Errorf("hitl/telegram: unmarshal %s result: %w", method, err)
		}
	}
	return nil
}

func (b *TelegramBot) redactErr(err error) string {
	if err == nil {
		return ""
	}
	return b.redactString(err.Error())
}

func (b *TelegramBot) redactString(s string) string {
	if b.token == "" {
		return s
	}
	return strings.ReplaceAll(s, b.token, "[REDACTED_TG_TOKEN]")
}

func formatTelegramStatusLine(t Ticket) string {
	note := escapeAndCapHTML(t.DecisionNote, 200)
	switch t.Status {
	case StatusApproved, StatusConsumed:
		if note != "" {
			return fmt.Sprintf("✅ <b>APPROVED</b> by %s", note)
		}
		return "✅ <b>APPROVED</b>"
	case StatusDenied:
		if note != "" {
			return fmt.Sprintf("❌ <b>DENIED</b> by %s", note)
		}
		return "❌ <b>DENIED</b>"
	case StatusExpired:
		return "⌛ <b>EXPIRED</b>"
	case StatusCancelled:
		return "🚫 <b>CANCELLED</b>"
	default:
		return fmt.Sprintf("ℹ️ Status: <b>%s</b>", escapeAndCapHTML(strings.ToUpper(string(t.Status)), 32))
	}
}

func formatTicketCard(t Ticket) string {
	var sb strings.Builder
	sb.WriteString("🚨 <b>WireFuse Approval Required</b>\n")
	sb.WriteString(fmt.Sprintf("<b>Ticket:</b> <code>%s</code>\n", escapeAndCapHTML(t.ID, 64)))
	sb.WriteString(fmt.Sprintf("<b>Service:</b> %s\n", escapeAndCapHTML(t.Service, 128)))
	if t.AgentID != "" {
		sb.WriteString(fmt.Sprintf("<b>Agent:</b> <code>%s</code>\n", escapeAndCapHTML(t.AgentID, 64)))
	}
	sb.WriteString(fmt.Sprintf("<b>Request:</b> <code>%s %s%s</code>\n",
		escapeAndCapHTML(t.Method, 16),
		escapeAndCapHTML(t.Host, 128),
		escapeAndCapHTML(t.Path, 240)))
	if t.AmountDisplay != "" {
		// FormatAmountWithCurrency bounds Currency independently so the actual amount is never hidden.
		sb.WriteString(fmt.Sprintf("<b>Amount:</b> <b>%s</b>\n", escapeAndCapHTML(FormatAmountWithCurrency(t.AmountDisplay, t.Currency), 128)))
	}
	if t.Payee != "" {
		sb.WriteString(fmt.Sprintf("<b>Payee:</b> <code>%s</code>\n", escapeAndCapHTML(t.Payee, 160)))
	}
	if t.Reason != "" {
		sb.WriteString(fmt.Sprintf("<b>Reason:</b> %s\n", escapeAndCapHTML(t.Reason, 400)))
	}
	sb.WriteString(fmt.Sprintf("<b>Intent:</b> <code>%s</code>\n", escapeAndCapHTML(formatIntentPreview(t.IntentHash), 40)))
	sb.WriteString(fmt.Sprintf("<b>Expires:</b> %s", t.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC")))
	return sb.String()
}

// escapeAndCapHTML truncates raw text and HTML-escapes it while guaranteeing
// the escaped result stays strictly within maxRunes (preventing HTML entity
// expansion from pushing Telegram messages over 4,096 chars).
func escapeAndCapHTML(s string, maxRunes int) string {
	s = truncateUTF8(s, maxRunes)
	esc := html.EscapeString(s)
	if len([]rune(esc)) <= maxRunes {
		return esc
	}
	runes := []rune(s)
	hi := len(runes)
	lo := 0
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := html.EscapeString(string(runes[:mid]))
		if len([]rune(cand)) <= maxRunes {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 {
		return ""
	}
	if lo < len(runes) && maxRunes >= 3 {
		cand := html.EscapeString(string(runes[:lo])) + "..."
		for len([]rune(cand)) > maxRunes && lo > 0 {
			lo--
			cand = html.EscapeString(string(runes[:lo])) + "..."
		}
		return cand
	}
	return html.EscapeString(string(runes[:lo]))
}

func formatAmountWithCurrency(amt, cur string) string {
	return FormatAmountWithCurrency(amt, cur)
}

func formatIntentPreview(hash string) string {
	if len(hash) <= 27 {
		return hash
	}
	return hash[:19] + "..." + hash[len(hash)-6:]
}

func intentShortTag(hash string) string {
	hexPart := strings.TrimPrefix(hash, "sha256:")
	if len(hexPart) > tgIntentTagLen {
		return hexPart[:tgIntentTagLen]
	}
	return hexPart
}

func parseCallbackData(data string) (action, ticketID, intentTag string, ok bool) {
	if !strings.HasPrefix(data, tgCallbackPrefix) {
		return "", "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(data, tgCallbackPrefix), ":")
	if len(parts) != 3 {
		return "", "", "", false
	}
	action, ticketID, intentTag = parts[0], parts[1], parts[2]
	if (action != "approve" && action != "deny") || ticketID == "" || intentTag == "" {
		return "", "", "", false
	}
	return action, ticketID, intentTag, true
}

func formatTelegramActor(u *tgUser, chatID int64) string {
	if u == nil {
		return fmt.Sprintf("telegram:chat:%d", chatID)
	}
	name := strings.TrimSpace(u.Username)
	if name != "" {
		return fmt.Sprintf("telegram:@%s (uid:%d, chat:%d)", name, u.ID, chatID)
	}
	full := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if full != "" {
		return fmt.Sprintf("telegram:%s (uid:%d, chat:%d)", full, u.ID, chatID)
	}
	return fmt.Sprintf("telegram:uid:%d (chat:%d)", u.ID, chatID)
}

// Telegram Bot API wire types (subset needed for long polling + inline buttons).

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message,omitempty"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgMessage struct {
	MessageID int64   `json:"message_id"`
	From      *tgUser `json:"from,omitempty"`
	Chat      tgChat  `json:"chat"`
	Text      string  `json:"text,omitempty"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    *tgUser    `json:"from,omitempty"`
	Message *tgMessage `json:"message,omitempty"`
	Data    string     `json:"data,omitempty"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineKeyboardButton `json:"inline_keyboard"`
}

type tgInlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
}
