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
	"time"
)

const (
	defaultTelegramBaseURL    = "https://api.telegram.org"
	defaultTelegramPollSec    = 25
	defaultTelegramAPITimeout = 10 * time.Second
	maxTrackedTelegramTickets = 512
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
	ChatID    int64
	MessageID int64
	BaseText  string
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
	readyCh    chan struct{}
	readyOnce  sync.Once

	cardCh chan cardSyncTask
	cardWG sync.WaitGroup

	mu          sync.Mutex
	sentByID    map[string][]sentTelegramMsg
	sentOrder   []string
	lastOffset  int64
	drainedOnce bool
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
		gate:         gate,
		token:        token,
		baseURL:      baseURL,
		allowedChats: allowedChats,
		chatOrder:    chatOrder,
		allowedUsers: allowedUsers,
		pollTimeout:  pollTimeout,
		drainOnStart: cfg.DrainOldUpdatesOnStart,
		apiClient:    apiClient,
		pollClient:   pollClient,
		logger:       logger,
		lifeCtx:      lifeCtx,
		lifeCancel:   lifeCancel,
		readyCh:      make(chan struct{}),
		cardCh:       make(chan cardSyncTask, 128),
		sentByID:     make(map[string][]sentTelegramMsg),
	}

	bot.cardWG.Add(1)
	go bot.cardSyncLoop()

	// Keep Telegram cards synchronized even when tickets are decided via CLI,
	// Web UI, Slack, or TTL expiration.
	gate.AddDecisionListener(func(tk Ticket) {
		bot.enqueueCardUpdate(tk)
	})
	return bot, nil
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
			if latest, ok := b.gate.Get(tk.ID); ok {
				tk = latest
			}
			if tk.Status == StatusPending || tk.Status == "" {
				continue
			}
			failed := b.updateSentCards(b.lifeCtx, tk, formatTelegramStatusLine(tk))
			if failed > 0 && task.attempt < maxTelegramCardRetries && b.lifeCtx.Err() == nil {
				delay := time.Duration(150*(1<<task.attempt)) * time.Millisecond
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
						}
					}
				}()
			}
		}
	}
}

func (b *TelegramBot) enqueueCardUpdate(tk Ticket) {
	if tk.ID == "" || tk.Status == "" || tk.Status == StatusPending || b.lifeCtx.Err() != nil {
		return
	}
	select {
	case b.cardCh <- cardSyncTask{ticket: tk, attempt: 0}:
	default:
		b.logger.Warn("telegram: card update queue full; dropping update", "ticket_id", tk.ID)
	}
}

// Ready returns a channel closed once startup initialization (including
// DrainOldUpdatesOnStart when enabled) has succeeded.
func (b *TelegramBot) Ready() <-chan struct{} {
	return b.readyCh
}

// Close cancels Run() and all in-flight Telegram outbound API calls and waits
// for background card sync workers to exit cleanly.
func (b *TelegramBot) Close() {
	b.closeOnce.Do(func() {
		b.lifeCancel()
		b.cardWG.Wait()
	})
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
// to every authorized Telegram chat. Each sent message is registered
// immediately after sendMessage returns so concurrent approval from an earlier
// chat never misses editing a later chat's card (fixes R-P1-07).
func (b *TelegramBot) Notify(ctx context.Context, ticket Ticket) error {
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
			if latest, ok := b.gate.Get(ticket.ID); ok && latest.Status != StatusPending {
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
	// Only mark drainedOnce AFTER the API call succeeded (fixes R-P1-06).
	b.drainedOnce = true
	b.mu.Unlock()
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
	b.enqueueCardUpdate(t)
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
		b.enqueueCardUpdate(t)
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
			html.EscapeString(t.ID),
			html.EscapeString(truncateUTF8(t.Service, 64)),
			html.EscapeString(t.Method),
			html.EscapeString(truncateUTF8(t.Host, 96)),
			html.EscapeString(truncateUTF8(t.Path, 160))))
		if t.AmountDisplay != "" {
			line.WriteString(" | amt=" + html.EscapeString(truncateUTF8(FormatAmountWithCurrency(t.AmountDisplay, t.Currency), 64)))
		}
		if t.Payee != "" {
			line.WriteString(" | payee=" + html.EscapeString(truncateUTF8(t.Payee, 96)))
		}
		line.WriteString(fmt.Sprintf(" | intent=<code>%s</code>", html.EscapeString(shortHash(t.IntentHash))))

		entry := line.String()
		if cur.Len()+len(entry) > maxTelegramMessageChars && cur.Len() > len(header) {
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

func (b *TelegramBot) updateSentCards(ctx context.Context, ticket Ticket, statusLine string) int {
	b.mu.Lock()
	refs := append([]sentTelegramMsg(nil), b.sentByID[ticket.ID]...)
	b.mu.Unlock()

	if len(refs) == 0 {
		return 0
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultTelegramAPITimeout)
	defer cancel()

	var remaining []sentTelegramMsg
	for _, ref := range refs {
		updated := ref.BaseText + "\n\n" + statusLine
		err := b.callAPI(callCtx, b.apiClient, "editMessageText", map[string]any{
			"chat_id":                  ref.ChatID,
			"message_id":               ref.MessageID,
			"text":                     updated,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}, nil)
		if err != nil {
			b.logger.Warn("telegram: editMessageText failed", "ticket_id", ticket.ID, "chat_id", ref.ChatID, "err", b.redactErr(err))
			remaining = append(remaining, ref)
		}
	}

	b.mu.Lock()
	cur := b.sentByID[ticket.ID]
	editedSet := make(map[int64]map[int64]struct{})
	for _, ref := range refs {
		failed := false
		for _, rem := range remaining {
			if rem.ChatID == ref.ChatID && rem.MessageID == ref.MessageID {
				failed = true
				break
			}
		}
		if !failed {
			if editedSet[ref.ChatID] == nil {
				editedSet[ref.ChatID] = make(map[int64]struct{})
			}
			editedSet[ref.ChatID][ref.MessageID] = struct{}{}
		}
	}
	var kept []sentTelegramMsg
	for _, item := range cur {
		if m, ok := editedSet[item.ChatID]; ok {
			if _, done := m[item.MessageID]; done {
				continue
			}
		}
		kept = append(kept, item)
	}
	if len(kept) == 0 {
		delete(b.sentByID, ticket.ID)
	} else {
		b.sentByID[ticket.ID] = kept
	}
	b.mu.Unlock()
	return len(remaining)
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
	note := html.EscapeString(t.DecisionNote)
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
		return fmt.Sprintf("ℹ️ Status: <b>%s</b>", html.EscapeString(strings.ToUpper(string(t.Status))))
	}
}

func formatTicketCard(t Ticket) string {
	var sb strings.Builder
	sb.WriteString("🚨 <b>WireFuse Approval Required</b>\n")
	sb.WriteString(fmt.Sprintf("<b>Ticket:</b> <code>%s</code>\n", html.EscapeString(t.ID)))
	sb.WriteString(fmt.Sprintf("<b>Service:</b> %s\n", html.EscapeString(truncateUTF8(t.Service, 128))))
	sb.WriteString(fmt.Sprintf("<b>Request:</b> <code>%s %s%s</code>\n",
		html.EscapeString(t.Method),
		html.EscapeString(truncateUTF8(t.Host, 128)),
		html.EscapeString(truncateUTF8(t.Path, 240))))
	if t.AmountDisplay != "" {
		sb.WriteString(fmt.Sprintf("<b>Amount:</b> <b>%s</b>\n", html.EscapeString(truncateUTF8(FormatAmountWithCurrency(t.AmountDisplay, t.Currency), 128))))
	}
	if t.Payee != "" {
		sb.WriteString(fmt.Sprintf("<b>Payee:</b> <code>%s</code>\n", html.EscapeString(truncateUTF8(t.Payee, 160))))
	}
	if t.Reason != "" {
		sb.WriteString(fmt.Sprintf("<b>Reason:</b> %s\n", html.EscapeString(truncateUTF8(t.Reason, 400))))
	}
	sb.WriteString(fmt.Sprintf("<b>Intent:</b> <code>%s</code>\n", html.EscapeString(formatIntentPreview(t.IntentHash))))
	sb.WriteString(fmt.Sprintf("<b>Expires:</b> %s", t.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC")))
	return sb.String()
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
