package hitl

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultSlackAPIBaseURL = "https://slack.com/api"
	defaultSlackAPITimeout = 10 * time.Second
	maxTrackedSlackTickets = 512
	slackSignatureMaxSkew  = 5 * time.Minute
	maxSlackCallbackBytes  = 256 << 10 // 256 KiB
)

// SlackConfig configures WireFuse's pure-stdlib Slack B2B approval channel.
// Supports both:
//   - Socket Mode (outbound-only WebSocket via AppToken `xapp-...`, zero public IP required)
//   - HTTP Interactivity callback (verified via SigningSecret HMAC-SHA256 + 5m anti-replay window)
type SlackConfig struct {
	// BotToken is the Slack Bot OAuth token (`xoxb-...`) used to post and update
	// Block Kit approval cards (required, never logged).
	BotToken string
	// AppToken is the Slack App-Level token (`xapp-...` with `connections:write`
	// scope) for outbound-only Socket Mode (no inbound public port required).
	AppToken string
	// SigningSecret is the Slack App Signing Secret used to verify inbound
	// Interactivity HTTP callbacks on InteractionHandler().
	SigningSecret string
	// AllowedChannelIDs lists Slack channel IDs (e.g. "C0123456789") authorized
	// to receive approval cards and trigger actions. Fail-closed: at least one required.
	AllowedChannelIDs []string
	// AllowedUserIDs optionally restricts which Slack user IDs (e.g. "U0123456789")
	// may approve or deny tickets inside allowed channels.
	AllowedUserIDs []string
	// APIBaseURL overrides https://slack.com/api (useful for tests).
	APIBaseURL string
	// ProxyURL optionally routes Slack HTTP and Socket Mode WebSocket calls
	// through an explicit corporate egress proxy.
	ProxyURL string
	// HTTPClient optionally overrides the HTTP client used for Slack Web API calls.
	HTTPClient *http.Client
	// TLSConfig optionally overrides the TLS config for Socket Mode WebSocket dials.
	TLSConfig *tls.Config
	// Logger receives operational and security warnings (all tokens redacted).
	Logger *slog.Logger
}

type sentSlackMsg struct {
	Channel string
	TS      string
	Ticket  Ticket
}

// SlackBot delivers Block Kit single-use approval cards to Slack channels and
// handles Approve/Deny button clicks via outbound Socket Mode or signed HTTP
// interactivity callbacks.
type SlackBot struct {
	gate            *Gate
	botToken        string
	appToken        string
	signingSecret   string
	allowedChannels map[string]struct{}
	channelOrder    []string
	allowedUsers    map[string]struct{}
	apiBaseURL      string
	proxyURL        string
	apiClient       *http.Client
	tlsConfig       *tls.Config
	logger          *slog.Logger
	now             func() time.Time
	lifeCtx         context.Context
	lifeCancel      context.CancelFunc

	mu        sync.Mutex
	sentByID  map[string][]sentSlackMsg
	sentOrder []string
}

// NewSlackBot validates cfg (fail-closed) and builds a SlackBot bound to gate.
func NewSlackBot(gate *Gate, cfg SlackConfig) (*SlackBot, error) {
	if gate == nil {
		return nil, errors.New("hitl/slack: gate is required")
	}
	botToken := strings.TrimSpace(cfg.BotToken)
	if botToken == "" {
		return nil, errors.New("hitl/slack: bot token (xoxb-...) is required")
	}
	appToken := strings.TrimSpace(cfg.AppToken)
	signingSecret := strings.TrimSpace(cfg.SigningSecret)
	if appToken == "" && signingSecret == "" {
		return nil, errors.New("hitl/slack: set either app_token (Socket Mode, no public IP) or signing_secret (HTTP interactivity)")
	}
	if len(cfg.AllowedChannelIDs) == 0 {
		return nil, errors.New("hitl/slack: at least one allowed channel ID is required (fail-closed)")
	}

	allowedChannels := make(map[string]struct{}, len(cfg.AllowedChannelIDs))
	channelOrder := make([]string, 0, len(cfg.AllowedChannelIDs))
	for _, cid := range cfg.AllowedChannelIDs {
		cid = strings.TrimSpace(cid)
		if cid == "" {
			continue
		}
		if _, dup := allowedChannels[cid]; !dup {
			allowedChannels[cid] = struct{}{}
			channelOrder = append(channelOrder, cid)
		}
	}
	if len(channelOrder) == 0 {
		return nil, errors.New("hitl/slack: at least one non-empty allowed channel ID is required")
	}

	allowedUsers := make(map[string]struct{}, len(cfg.AllowedUserIDs))
	for _, uid := range cfg.AllowedUserIDs {
		uid = strings.TrimSpace(uid)
		if uid != "" {
			allowedUsers[uid] = struct{}{}
		}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultSlackAPIBaseURL
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	apiClient := cfg.HTTPClient
	if apiClient == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if strings.TrimSpace(cfg.ProxyURL) != "" {
			pu, err := url.Parse(strings.TrimSpace(cfg.ProxyURL))
			if err != nil {
				return nil, fmt.Errorf("hitl/slack: invalid proxy URL: %w", err)
			}
			tr.Proxy = http.ProxyURL(pu)
		}
		apiClient = &http.Client{
			Transport: tr,
			Timeout:   defaultSlackAPITimeout,
		}
	}

	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	bot := &SlackBot{
		gate:            gate,
		botToken:        botToken,
		appToken:        appToken,
		signingSecret:   signingSecret,
		allowedChannels: allowedChannels,
		channelOrder:    channelOrder,
		allowedUsers:    allowedUsers,
		apiBaseURL:      baseURL,
		proxyURL:        strings.TrimSpace(cfg.ProxyURL),
		apiClient:       apiClient,
		tlsConfig:       cfg.TLSConfig,
		logger:          logger,
		now:             time.Now,
		lifeCtx:         lifeCtx,
		lifeCancel:      lifeCancel,
		sentByID:        make(map[string][]sentSlackMsg),
	}
	gate.AddDecisionListener(func(tk Ticket) {
		if bot.lifeCtx.Err() != nil {
			return
		}
		bot.updateSentCards(bot.lifeCtx, tk, formatSlackStatusLine(tk))
	})
	return bot, nil
}

// Close cancels all in-flight Slack API calls.
func (s *SlackBot) Close() {
	s.lifeCancel()
}

// ParseStringList splits a comma-separated list of Slack channel/user IDs.
func ParseStringList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// HasSocketMode reports whether AppToken is configured for outbound Socket Mode.
func (s *SlackBot) HasSocketMode() bool {
	return s != nil && s.appToken != ""
}

// HasInteractivityCallback reports whether SigningSecret is configured for HTTP callbacks.
func (s *SlackBot) HasInteractivityCallback() bool {
	return s != nil && s.signingSecret != ""
}

// Notify posts a Block Kit per-intent approval card with Approve / Deny buttons
// to every authorized Slack channel.
func (s *SlackBot) Notify(ctx context.Context, ticket Ticket) error {
	blocks := buildSlackTicketBlocks(ticket, "")
	fallback := fmt.Sprintf("WireFuse Approval Required: %s %s %s%s (%s)",
		ticket.ID, ticket.Method, ticket.Host, ticket.Path, formatAmountWithCurrency(ticket.AmountDisplay, ticket.Currency))

	callCtx, cancel := context.WithTimeout(s.lifeCtx, defaultSlackAPITimeout)
	defer cancel()

	var errs []error
	for _, ch := range s.channelOrder {
		if callCtx.Err() != nil {
			errs = append(errs, callCtx.Err())
			break
		}
		var resp struct {
			Channel string `json:"channel"`
			TS      string `json:"ts"`
		}
		err := s.callSlackAPI(callCtx, s.botToken, "chat.postMessage", map[string]any{
			"channel": ch,
			"text":    fallback,
			"blocks":  blocks,
		}, &resp)
		if err != nil {
			errs = append(errs, fmt.Errorf("channel %s: %w", ch, err))
			continue
		}
		if resp.TS != "" {
			postedCh := resp.Channel
			if postedCh == "" {
				postedCh = ch
			}
			s.trackSentMessages(ticket.ID, []sentSlackMsg{{
				Channel: postedCh,
				TS:      resp.TS,
				Ticket:  ticket,
			}})
			if latest, ok := s.gate.Get(ticket.ID); ok && latest.Status != StatusPending {
				s.updateSentCards(callCtx, latest, formatSlackStatusLine(latest))
			}
		}
	}
	return errors.Join(errs...)
}

// Run starts the outbound-only Slack Socket Mode loop until ctx is canceled.
func (s *SlackBot) Run(ctx context.Context) error {
	if s.appToken == "" {
		return errors.New("hitl/slack: Socket Mode requires AppToken (xapp-...)")
	}
	stopBridge := context.AfterFunc(ctx, s.lifeCancel)
	defer stopBridge()
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := s.runSocketSession(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			s.logger.Warn("slack: socket mode session ended; reconnecting", "backoff", backoff.String(), "err", s.redactErr(err))
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		} else {
			backoff = time.Second
		}
	}
}

func (s *SlackBot) runSocketSession(ctx context.Context) error {
	var openResp struct {
		URL string `json:"url"`
	}
	openCtx, cancel := context.WithTimeout(ctx, defaultSlackAPITimeout)
	err := s.callSlackAPI(openCtx, s.appToken, "apps.connections.open", map[string]any{}, &openResp)
	cancel()
	if err != nil {
		return fmt.Errorf("apps.connections.open: %w", err)
	}
	if strings.TrimSpace(openResp.URL) == "" {
		return errors.New("apps.connections.open returned empty WebSocket URL")
	}

	ws, err := dialWebSocket(ctx, openResp.URL, s.tlsConfig, s.proxyURL)
	if err != nil {
		return err
	}
	defer func() { _ = ws.Close() }()

	for {
		msgBytes, err := ws.ReadTextMessage(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		var env struct {
			EnvelopeID string          `json:"envelope_id"`
			Type       string          `json:"type"`
			Payload    json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(msgBytes, &env); err != nil {
			s.logger.Warn("slack: invalid socket mode envelope", "err", err)
			continue
		}
		if env.EnvelopeID != "" {
			ack, _ := json.Marshal(map[string]string{"envelope_id": env.EnvelopeID})
			if werr := ws.WriteTextMessage(ack); werr != nil {
				return fmt.Errorf("ack envelope: %w", werr)
			}
		}
		switch env.Type {
		case "disconnect":
			// Slack requests graceful reconnect.
			return nil
		case "interactive":
			s.handleInteractiveRaw(ctx, env.Payload)
		}
	}
}

// InteractionHandler returns an http.Handler for Slack Interactivity HTTP
// callbacks (POST application/x-www-form-urlencoded with `payload=...`),
// enforcing Slack's HMAC-SHA256 signature and 5-minute anti-replay window.
func (s *SlackBot) InteractionHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.signingSecret == "" {
			http.Error(w, "slack interactivity callback not configured", http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxSlackCallbackBytes)
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		if err := s.verifySignature(r.Header, rawBody); err != nil {
			s.logger.Warn("slack: rejected interactivity request with invalid signature", "err", err)
			http.Error(w, "invalid slack signature", http.StatusUnauthorized)
			return
		}

		vals, err := url.ParseQuery(string(rawBody))
		if err != nil {
			http.Error(w, "invalid form body", http.StatusBadRequest)
			return
		}
		payloadRaw := vals.Get("payload")
		if payloadRaw == "" {
			http.Error(w, "missing payload field", http.StatusBadRequest)
			return
		}
		statusText := s.handleInteractiveRaw(r.Context(), []byte(payloadRaw))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": statusText})
	})
}

func (s *SlackBot) verifySignature(h http.Header, rawBody []byte) error {
	tsStr := strings.TrimSpace(h.Get("X-Slack-Request-Timestamp"))
	sig := strings.TrimSpace(h.Get("X-Slack-Signature"))
	if tsStr == "" || sig == "" {
		return errors.New("missing X-Slack-Request-Timestamp or X-Slack-Signature")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid timestamp: %w", err)
	}
	diff := s.now().UTC().Sub(time.Unix(ts, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > slackSignatureMaxSkew {
		return errors.New("slack request timestamp outside replay window")
	}

	mac := hmac.New(sha256.New, []byte(s.signingSecret))
	mac.Write([]byte("v0:" + tsStr + ":"))
	mac.Write(rawBody)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if len(sig) != len(expected) || subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return errors.New("HMAC signature mismatch")
	}
	return nil
}

type slackInteractivePayload struct {
	Type string `json:"type"`
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Name     string `json:"name"`
	} `json:"user"`
	Channel struct {
		ID string `json:"id"`
	} `json:"channel"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
	} `json:"actions"`
}

func (s *SlackBot) handleInteractiveRaw(ctx context.Context, raw []byte) string {
	var p slackInteractivePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		s.logger.Warn("slack: decode interactive payload failed", "err", err)
		return "invalid payload"
	}
	if p.Type != "block_actions" || len(p.Actions) == 0 {
		return "ignored"
	}

	channelID := strings.TrimSpace(p.Channel.ID)
	userID := strings.TrimSpace(p.User.ID)
	if !s.isAuthorized(channelID, userID) {
		s.logger.Warn("slack: rejected unauthorized approval click", "channel_id", channelID, "user_id", userID)
		return "unauthorized"
	}

	act := p.Actions[0]
	action, ticketID, intentTag, ok := parseCallbackData(act.Value)
	if !ok {
		return "unrecognized action"
	}

	existing, found := s.gate.Get(ticketID)
	if !found {
		return "ticket not found"
	}
	if intentShortTag(existing.IntentHash) != intentTag {
		s.logger.Warn("slack: callback intent hash tag mismatch", "ticket_id", ticketID, "channel_id", channelID, "user_id", userID)
		return "intent mismatch"
	}

	actor := formatSlackActor(p.User.Username, p.User.Name, userID, channelID)
	var (
		tk  Ticket
		err error
	)
	switch action {
	case "approve":
		tk, err = s.gate.Approve(ticketID, actor)
	case "deny":
		tk, err = s.gate.Deny(ticketID, actor)
	default:
		return "unsupported action"
	}

	if err != nil {
		if tk.Status != "" {
			s.updateSentCards(ctx, tk, fmt.Sprintf(":information_source: Status: *%s*", strings.ToUpper(string(tk.Status))))
		}
		return err.Error()
	}

	if action == "approve" {
		s.updateSentCards(ctx, tk, fmt.Sprintf(":white_check_mark: *APPROVED* by %s", actor))
		return "approved"
	}
	s.updateSentCards(ctx, tk, fmt.Sprintf(":x: *DENIED* by %s", actor))
	return "denied"
}

func (s *SlackBot) isAuthorized(channelID, userID string) bool {
	if _, ok := s.allowedChannels[channelID]; !ok {
		return false
	}
	if len(s.allowedUsers) > 0 {
		if _, ok := s.allowedUsers[userID]; !ok {
			return false
		}
	}
	return true
}

func (s *SlackBot) updateSentCards(ctx context.Context, tk Ticket, statusLine string) {
	s.mu.Lock()
	refs := append([]sentSlackMsg(nil), s.sentByID[tk.ID]...)
	s.mu.Unlock()

	if len(refs) == 0 {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultSlackAPITimeout)
	defer cancel()

	var failed []sentSlackMsg
	for _, ref := range refs {
		blocks := buildSlackTicketBlocks(ref.Ticket, statusLine)
		if err := s.callSlackAPI(callCtx, s.botToken, "chat.update", map[string]any{
			"channel": ref.Channel,
			"ts":      ref.TS,
			"text":    statusLine,
			"blocks":  blocks,
		}, nil); err != nil {
			s.logger.Warn("slack: chat.update failed", "ticket_id", tk.ID, "channel", ref.Channel, "err", s.redactErr(err))
			failed = append(failed, ref)
		}
	}

	s.mu.Lock()
	cur := s.sentByID[tk.ID]
	var kept []sentSlackMsg
	for _, item := range cur {
		wasAttempted := false
		didFail := false
		for _, r := range refs {
			if r.Channel == item.Channel && r.TS == item.TS {
				wasAttempted = true
				break
			}
		}
		if !wasAttempted {
			kept = append(kept, item)
			continue
		}
		for _, f := range failed {
			if f.Channel == item.Channel && f.TS == item.TS {
				didFail = true
				break
			}
		}
		if didFail {
			kept = append(kept, item)
		}
	}
	if len(kept) == 0 {
		delete(s.sentByID, tk.ID)
	} else {
		s.sentByID[tk.ID] = kept
	}
	s.mu.Unlock()
}

func formatSlackStatusLine(t Ticket) string {
	note := escapeSlackMrkdwn(t.DecisionNote)
	switch t.Status {
	case StatusApproved, StatusConsumed:
		if note != "" {
			return fmt.Sprintf(":white_check_mark: *APPROVED* by %s", note)
		}
		return ":white_check_mark: *APPROVED*"
	case StatusDenied:
		if note != "" {
			return fmt.Sprintf(":x: *DENIED* by %s", note)
		}
		return ":x: *DENIED*"
	case StatusExpired:
		return ":hourglass: *EXPIRED*"
	case StatusCancelled:
		return ":no_entry_sign: *CANCELLED*"
	default:
		return fmt.Sprintf(":information_source: Status: *%s*", strings.ToUpper(string(t.Status)))
	}
}

func (s *SlackBot) trackSentMessages(ticketID string, refs []sentSlackMsg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sentByID[ticketID]; !exists {
		s.sentOrder = append(s.sentOrder, ticketID)
	}
	s.sentByID[ticketID] = append(s.sentByID[ticketID], refs...)
	for len(s.sentOrder) > maxTrackedSlackTickets {
		oldest := s.sentOrder[0]
		s.sentOrder = s.sentOrder[1:]
		delete(s.sentByID, oldest)
	}
}

func (s *SlackBot) callSlackAPI(ctx context.Context, bearerToken, method string, payload any, out any) error {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("hitl/slack: marshal %s: %w", method, err)
	}
	endpoint := s.apiBaseURL + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("hitl/slack: build %s request: %s", method, s.redactString(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+bearerToken)

	resp, err := s.apiClient.Do(req)
	if err != nil {
		return fmt.Errorf("hitl/slack: call %s: %s", method, s.redactString(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("hitl/slack: read %s response: %s", method, s.redactString(err.Error()))
	}
	var env struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("hitl/slack: decode %s (HTTP %d): %w", method, resp.StatusCode, err)
	}
	if !env.OK {
		return fmt.Errorf("hitl/slack: %s rejected: %s", method, s.redactString(env.Error))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("hitl/slack: unmarshal %s result: %w", method, err)
		}
	}
	return nil
}

func (s *SlackBot) redactErr(err error) string {
	if err == nil {
		return ""
	}
	return s.redactString(err.Error())
}

func (s *SlackBot) redactString(v string) string {
	if s.botToken != "" {
		v = strings.ReplaceAll(v, s.botToken, "[REDACTED_SLACK_TOKEN]")
	}
	if s.appToken != "" {
		v = strings.ReplaceAll(v, s.appToken, "[REDACTED_SLACK_TOKEN]")
	}
	if s.signingSecret != "" {
		v = strings.ReplaceAll(v, s.signingSecret, "[REDACTED_SLACK_SECRET]")
	}
	return v
}

func buildSlackTicketBlocks(t Ticket, finalStatus string) []map[string]any {
	fields := []map[string]any{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Ticket:*\n`%s`", escapeSlackMrkdwn(t.ID))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Service:*\n%s", escapeSlackMrkdwn(t.Service))},
	}
	if t.AmountDisplay != "" {
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*Amount:*\n*%s*", escapeSlackMrkdwn(formatAmountWithCurrency(t.AmountDisplay, t.Currency))),
		})
	}
	if t.Payee != "" {
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*Payee:*\n`%s`", escapeSlackMrkdwn(t.Payee)),
		})
	}
	fields = append(fields,
		map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Request:*\n`%s %s%s`", escapeSlackMrkdwn(t.Method), escapeSlackMrkdwn(t.Host), escapeSlackMrkdwn(t.Path))},
		map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Expires:*\n%s", t.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC"))},
	)

	blocks := []map[string]any{
		{
			"type": "header",
			"text": map[string]any{"type": "plain_text", "text": "WireFuse Approval Required", "emoji": true},
		},
		{
			"type":   "section",
			"fields": fields,
		},
		{
			"type": "section",
			"text": map[string]any{
				"type": "mrkdwn",
				"text": fmt.Sprintf("*Reason:* %s\n*Intent Hash:* `%s`",
					escapeSlackMrkdwn(t.Reason),
					escapeSlackMrkdwn(formatIntentPreview(t.IntentHash))),
			},
		},
	}

	if finalStatus != "" {
		blocks = append(blocks, map[string]any{
			"type": "context",
			"elements": []map[string]any{
				{"type": "mrkdwn", "text": finalStatus},
			},
		})
		return blocks
	}

	tag := intentShortTag(t.IntentHash)
	blocks = append(blocks, map[string]any{
		"type": "actions",
		"elements": []map[string]any{
			{
				"type":      "button",
				"style":     "primary",
				"action_id": "wirefuse_approve",
				"text":      map[string]any{"type": "plain_text", "text": "Approve (Single-Use)", "emoji": true},
				"value":     fmt.Sprintf("%sapprove:%s:%s", tgCallbackPrefix, t.ID, tag),
			},
			{
				"type":      "button",
				"style":     "danger",
				"action_id": "wirefuse_deny",
				"text":      map[string]any{"type": "plain_text", "text": "Deny", "emoji": true},
				"value":     fmt.Sprintf("%sdeny:%s:%s", tgCallbackPrefix, t.ID, tag),
			},
		},
	})
	return blocks
}

func escapeSlackMrkdwn(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'")
	return r.Replace(s)
}

func formatSlackActor(username, name, userID, channelID string) string {
	handle := strings.TrimSpace(username)
	if handle == "" {
		handle = strings.TrimSpace(name)
	}
	if handle != "" {
		return fmt.Sprintf("slack:@%s (uid:%s, ch:%s)", handle, userID, channelID)
	}
	return fmt.Sprintf("slack:uid:%s (ch:%s)", userID, channelID)
}
