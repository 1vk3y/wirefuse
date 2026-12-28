package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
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
	tgCallbackPrefix          = "wf:"
	tgIntentTagLen            = 12
)

// TelegramConfig configures WireFuse's pure-stdlib Telegram Bot long-polling
// approval channel (no public IP or inbound webhook required).
type TelegramConfig struct {
	// Token is the BotFather token (required, never logged).
	Token string
	// AllowedChatIDs lists Telegram chat IDs (DMs or group chats) authorized to
	// receive approval cards and interact with the bot. Fail-closed: at least one
	// chat ID is required.
	AllowedChatIDs []int64
	// AllowedUserIDs optionally restricts which Telegram user IDs may approve or
	// deny tickets (recommended when AllowedChatIDs includes a shared group).
	// When empty, any user inside an AllowedChatID is permitted.
	AllowedUserIDs []int64
	// BaseURL overrides the Telegram Bot API endpoint (defaults to https://api.telegram.org).
	BaseURL string
	// ProxyURL optionally routes Telegram API calls through a dedicated HTTP/HTTPS
	// proxy instead of the environment proxy.
	ProxyURL string
	// PollTimeout controls Telegram getUpdates long-poll duration (defaults to 25s).
	PollTimeout time.Duration
	// DrainOldUpdatesOnStart discards queued updates generated before startup so
	// stale approve clicks from prior runs can never replay unexpectedly.
	DrainOldUpdatesOnStart bool
	// HTTPClient optionally overrides the underlying HTTP client (useful for tests).
	HTTPClient *http.Client
	// Logger receives operational and security warning logs (tokens redacted).
	Logger *slog.Logger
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

	mu          sync.Mutex
	sentByID    map[string][]sentTelegramMsg
	sentOrder   []string
	lastOffset  int64
	drainedOnce bool
}

// NewTelegramBot validates cfg (fail-closed) and constructs a TelegramBot
// bound to gate.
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

	return &TelegramBot{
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
		sentByID:     make(map[string][]sentTelegramMsg),
	}, nil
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
// to every authorized Telegram chat.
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

	// Detach from short-lived agent request context cancellation while bounding
	// each outbound Telegram API call to defaultTelegramAPITimeout.
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTelegramAPITimeout)
	defer cancel()

	var errs []error
	var refs []sentTelegramMsg
	for _, chatID := range b.chatOrder {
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
			refs = append(refs, sentTelegramMsg{
				ChatID:    chatID,
				MessageID: sent.MessageID,
				BaseText:  text,
			})
		}
	}
	if len(refs) > 0 {
		b.trackSentMessages(ticket.ID, refs)
	}
	return errors.Join(errs...)
}

// Run starts the long-polling loop until ctx is canceled.
func (b *TelegramBot) Run(ctx context.Context) error {
	if b.drainOnStart {
		if err := b.drainOldUpdates(ctx); err != nil && ctx.Err() == nil {
			b.logger.Warn("telegram: failed to drain pre-startup updates", "err", b.redactErr(err))
		}
	}

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		updates, err := b.PollOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			b.logger.Warn("telegram: getUpdates failed; retrying", "backoff", backoff.String(), "err", b.redactErr(err))
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
			continue
		}
		backoff = time.Second
		for _, upd := range updates {
			b.handleUpdate(ctx, upd)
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
	b.drainedOnce = true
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
	if len(updates) > 0 {
		maxID := updates[0].UpdateID
		for _, u := range updates[1:] {
			if u.UpdateID > maxID {
				maxID = u.UpdateID
			}
		}
		b.mu.Lock()
		b.lastOffset = maxID + 1
		b.mu.Unlock()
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

	// Verify intent binding tag before applying decision (defense-in-depth).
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
		if t.Status == "" {
			statusMsg = "Action failed: " + err.Error()
		}
		_ = b.answerCallback(ctx, cq.ID, statusMsg, true)
		if t.Status != "" {
			b.updateSentCards(ctx, t, fmt.Sprintf("ℹ️ Status: <b>%s</b>", html.EscapeString(strings.ToUpper(string(t.Status)))))
		}
		return
	}

	if action == "approve" {
		_ = b.answerCallback(ctx, cq.ID, "Approved single-use intent "+ticketID, false)
		b.updateSentCards(ctx, t, fmt.Sprintf("✅ <b>APPROVED</b> by %s", html.EscapeString(actor)))
	} else {
		_ = b.answerCallback(ctx, cq.ID, "Denied intent "+ticketID, false)
		b.updateSentCards(ctx, t, fmt.Sprintf("❌ <b>DENIED</b> by %s", html.EscapeString(actor)))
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
			_ = b.sendSimpleText(ctx, chatID, "No pending WireFuse approval tickets.")
			return
		}
		sort.Slice(pending, func(i, j int) bool {
			return pending[i].CreatedAt.Before(pending[j].CreatedAt)
		})
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("<b>Pending WireFuse Approvals (%d)</b>\n", len(pending)))
		for _, t := range pending {
			sb.WriteString(fmt.Sprintf("\n• <code>%s</code> | %s | %s %s%s",
				html.EscapeString(t.ID),
				html.EscapeString(t.Service),
				html.EscapeString(t.Method),
				html.EscapeString(t.Host),
				html.EscapeString(t.Path)))
			if t.AmountDisplay != "" {
				sb.WriteString(" | amt=" + html.EscapeString(formatAmountWithCurrency(t.AmountDisplay, t.Currency)))
			}
			if t.Payee != "" {
				sb.WriteString(" | payee=" + html.EscapeString(t.Payee))
			}
			sb.WriteString(fmt.Sprintf(" | intent=<code>%s</code>", html.EscapeString(shortHash(t.IntentHash))))
		}
		_ = b.sendSimpleText(ctx, chatID, sb.String())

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
			b.updateSentCards(ctx, t, fmt.Sprintf("✅ <b>APPROVED</b> by %s", html.EscapeString(actor)))
			_ = b.sendSimpleText(ctx, chatID, fmt.Sprintf("✅ Approved single-use ticket <code>%s</code> (intent <code>%s</code>).", html.EscapeString(t.ID), html.EscapeString(shortHash(t.IntentHash))))
		} else {
			b.updateSentCards(ctx, t, fmt.Sprintf("❌ <b>DENIED</b> by %s", html.EscapeString(actor)))
			_ = b.sendSimpleText(ctx, chatID, fmt.Sprintf("❌ Denied ticket <code>%s</code>.", html.EscapeString(t.ID)))
		}

	case "/start", "/help":
		_ = b.sendSimpleText(ctx, chatID,
			"<b>WireFuse Remote Approval Bot</b>\n"+
				"• Tap inline buttons on approval cards to approve/deny one exact intent.\n"+
				"• <code>/pending</code> — list pending tickets\n"+
				"• <code>/approve &lt;ticket_id&gt; [note]</code> — approve one ticket\n"+
				"• <code>/deny &lt;ticket_id&gt; [note]</code> — deny one ticket")
	}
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
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTelegramAPITimeout)
	defer cancel()
	return b.callAPI(callCtx, b.apiClient, "answerCallbackQuery", map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
		"show_alert":        showAlert,
	}, nil)
}

func (b *TelegramBot) sendSimpleText(ctx context.Context, chatID int64, htmlText string) error {
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTelegramAPITimeout)
	defer cancel()
	return b.callAPI(callCtx, b.apiClient, "sendMessage", map[string]any{
		"chat_id":                  chatID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}, nil)
}

func (b *TelegramBot) updateSentCards(ctx context.Context, ticket Ticket, statusLine string) {
	b.mu.Lock()
	refs := append([]sentTelegramMsg(nil), b.sentByID[ticket.ID]...)
	delete(b.sentByID, ticket.ID)
	b.mu.Unlock()

	if len(refs) == 0 {
		return
	}
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTelegramAPITimeout)
	defer cancel()

	for _, ref := range refs {
		updated := ref.BaseText + "\n\n" + statusLine
		_ = b.callAPI(callCtx, b.apiClient, "editMessageText", map[string]any{
			"chat_id":                  ref.ChatID,
			"message_id":               ref.MessageID,
			"text":                     updated,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}, nil)
	}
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

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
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

func formatTicketCard(t Ticket) string {
	var sb strings.Builder
	sb.WriteString("🚨 <b>WireFuse Approval Required</b>\n")
	sb.WriteString(fmt.Sprintf("<b>Ticket:</b> <code>%s</code>\n", html.EscapeString(t.ID)))
	sb.WriteString(fmt.Sprintf("<b>Service:</b> %s\n", html.EscapeString(t.Service)))
	sb.WriteString(fmt.Sprintf("<b>Request:</b> <code>%s %s%s</code>\n",
		html.EscapeString(t.Method),
		html.EscapeString(t.Host),
		html.EscapeString(t.Path)))
	if t.AmountDisplay != "" {
		sb.WriteString(fmt.Sprintf("<b>Amount:</b> <b>%s</b>\n", html.EscapeString(formatAmountWithCurrency(t.AmountDisplay, t.Currency))))
	}
	if t.Payee != "" {
		sb.WriteString(fmt.Sprintf("<b>Payee:</b> <code>%s</code>\n", html.EscapeString(t.Payee)))
	}
	if t.Reason != "" {
		sb.WriteString(fmt.Sprintf("<b>Reason:</b> %s\n", html.EscapeString(t.Reason)))
	}
	sb.WriteString(fmt.Sprintf("<b>Intent:</b> <code>%s</code>\n", html.EscapeString(formatIntentPreview(t.IntentHash))))
	sb.WriteString(fmt.Sprintf("<b>Expires:</b> %s", t.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC")))
	return sb.String()
}

func formatAmountWithCurrency(amt, cur string) string {
	if cur != "" {
		return amt + " " + cur
	}
	return amt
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
