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
	"sync/atomic"
	"time"
)

const (
	defaultSlackAPIBaseURL    = "https://slack.com/api"
	defaultSlackAPITimeout    = 10 * time.Second
	defaultSlackHTTPACKBudget = 500 * time.Millisecond // strictly under Slack's 3-second HTTP ACK deadline
	maxTrackedSlackTickets    = 512
	slackSignatureMaxSkew     = 5 * time.Minute
	maxSlackCallbackBytes     = 256 << 10 // 256 KiB
	maxSlackCardRetries       = 3
	slackDecisionWorkers      = 4
	slackDecisionQueueSize    = 256
	maxSlackSectionRunes      = 2000
	maxSlackFallbackRunes     = 300
)

var (
	errSlackPlannedDisconnect = errors.New("hitl/slack: planned server disconnect")
	errSlackUnexpectedEOF     = errors.New("hitl/slack: unexpected socket mode EOF")
	errSlackDecisionQueueFull = errors.New("hitl/slack: decision queue full")
)

// SlackConfig configures WireFuse's pure-stdlib Slack B2B approval channel.
type SlackConfig struct {
	BotToken          string
	AppToken          string
	SigningSecret     string
	AllowedChannelIDs []string
	AllowedUserIDs    []string
	APIBaseURL        string
	ProxyURL          string
	HTTPACKBudget     time.Duration
	HTTPClient        *http.Client
	TLSConfig         *tls.Config
	Logger            *slog.Logger
}

type sentSlackMsg struct {
	Channel         string
	TS              string
	Ticket          Ticket
	lastSyncVersion uint64
	syncAttempts    int
}

type cardSyncTask struct {
	ticket  Ticket
	attempt int
}

type slackDecisionResult struct {
	message string
	err     error
}

type slackDecisionTask struct {
	action   string
	ticketID string
	actor    string
	done     chan slackDecisionResult
}

// SlackBot delivers Block Kit single-use approval cards to Slack channels and
// handles Approve/Deny button clicks via outbound Socket Mode or signed HTTP
// interactivity callbacks. Both decision auditing and card updates are backed
// by bounded worker pools so Slack's 3-second HTTP ACK deadline is never
// breached while strictly preserving audit-before-publish invariants and
// two-phase graceful drain on Shutdown/Close.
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
	ackBudget       time.Duration
	apiClient       *http.Client
	tlsConfig       *tls.Config
	logger          *slog.Logger
	now             func() time.Time

	runCtx         context.Context
	runCancel      context.CancelFunc
	lifeCtx        context.Context
	lifeCancel     context.CancelFunc
	acceptStopOnce sync.Once
	lifeStopOnce   sync.Once
	decisionDone   chan struct{}
	cardDone       chan struct{}

	decisionCh      chan slackDecisionTask
	decisionWG      sync.WaitGroup
	failedDecisions atomic.Uint64
	closedRejects   atomic.Uint64

	cardCh chan cardSyncTask
	cardWG sync.WaitGroup

	mu               sync.Mutex
	accepting        bool
	sentByID         map[string][]sentSlackMsg
	sentOrder        []string
	inFlightDec      map[string]struct{}
	cardSyncInFlight map[string]bool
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
		if cfg.TLSConfig != nil {
			tr.TLSClientConfig = cfg.TLSConfig.Clone()
		}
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

	ackBudget := cfg.HTTPACKBudget
	if ackBudget <= 0 || ackBudget > 2500*time.Millisecond {
		ackBudget = defaultSlackHTTPACKBudget
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	bot := &SlackBot{
		gate:             gate,
		botToken:         botToken,
		appToken:         appToken,
		signingSecret:    signingSecret,
		allowedChannels:  allowedChannels,
		channelOrder:     channelOrder,
		allowedUsers:     allowedUsers,
		apiBaseURL:       baseURL,
		proxyURL:         strings.TrimSpace(cfg.ProxyURL),
		ackBudget:        ackBudget,
		apiClient:        apiClient,
		tlsConfig:        cfg.TLSConfig,
		logger:           logger,
		now:              time.Now,
		runCtx:           runCtx,
		runCancel:        runCancel,
		lifeCtx:          lifeCtx,
		lifeCancel:       lifeCancel,
		decisionDone:     make(chan struct{}),
		cardDone:         make(chan struct{}),
		decisionCh:       make(chan slackDecisionTask, slackDecisionQueueSize),
		cardCh:           make(chan cardSyncTask, 128),
		accepting:        true,
		sentByID:         make(map[string][]sentSlackMsg),
		inFlightDec:      make(map[string]struct{}),
		cardSyncInFlight: make(map[string]bool),
	}

	// Bounded decision workers decouple Slack's 3-second HTTP ACK deadline from
	// potentially slow approval audit persistence while strictly preserving
	// audit-before-publish invariants (fixes RC-P1-04 & V-P1-01).
	for i := 0; i < slackDecisionWorkers; i++ {
		bot.decisionWG.Add(1)
		go bot.decisionLoop()
	}

	// Background card-sync worker decouples Slack 3s HTTP ACK from slow chat.update
	// and performs bounded retries on transient card-update failures (F-P1-05, F-P2-03).
	bot.cardWG.Add(1)
	go bot.cardSyncLoop()

	// Gate's DecisionListener is the SINGLE authoritative trigger for normal card sync
	// so each message ref for a ticket version never exceeds 4 attempts (fixes RC-P2-03 & V-P2-02).
	gate.AddDecisionListener(func(tk Ticket) {
		bot.enqueueCardUpdate(tk)
	})
	return bot, nil
}

func (s *SlackBot) decisionLoop() {
	defer s.decisionWG.Done()
	// Range until decisionCh is closed AND completely drained so already-ACKed
	// operator decisions are never silently dropped on Shutdown/Close (fixes V-P1-01).
	for task := range s.decisionCh {
		var (
			tk  Ticket
			err error
		)
		switch task.action {
		case "approve":
			tk, err = s.gate.Approve(task.ticketID, task.actor)
		case "deny":
			tk, err = s.gate.Deny(task.ticketID, task.actor)
		default:
			err = fmt.Errorf("unsupported action %q", task.action)
		}
		s.clearInFlightDecision(task.ticketID)

		res := slackDecisionResult{err: err}
		if err != nil {
			s.failedDecisions.Add(1)
			s.logger.Warn("slack: decision execution failed", "ticket_id", task.ticketID, "action", task.action, "err", err)
			res.message = err.Error()
			// NEVER overwrite cards with StatusPending when another decision is in progress (F-P1-07).
			if tk.Status != "" && tk.Status != StatusPending {
				s.enqueueCardUpdate(tk)
			}
		} else if task.action == "approve" {
			res.message = "approved"
		} else {
			res.message = "denied"
		}
		if task.done != nil {
			task.done <- res
		}
	}
}

func (s *SlackBot) clearInFlightDecision(ticketID string) {
	s.mu.Lock()
	delete(s.inFlightDec, ticketID)
	s.mu.Unlock()
}

// Name identifies this ApprovalChannel implementation.
func (s *SlackBot) Name() string { return "slack" }

// HasEventLoop reports whether SlackBot runs an outbound Socket Mode loop.
func (s *SlackBot) HasEventLoop() bool { return s.HasSocketMode() }

// FailedDecisions returns the number of asynchronous Slack decision tasks that
// returned an error (e.g. audit failure, expiration, queue overflow, closing
// rejection, or shutdown drop).
func (s *SlackBot) FailedDecisions() uint64 {
	return s.failedDecisions.Load()
}

// ClosedRejectedDecisions returns the number of interactive decisions rejected
// because Shutdown/Close had already stopped accepting new work (S-P3-01).
func (s *SlackBot) ClosedRejectedDecisions() uint64 {
	return s.closedRejects.Load()
}

func (s *SlackBot) cardSyncLoop() {
	defer s.cardWG.Done()
	for {
		select {
		case <-s.lifeCtx.Done():
			return
		case task := <-s.cardCh:
			if s.lifeCtx.Err() != nil {
				return
			}
			// Pure in-memory Gate.Peek avoids running unrelated expiration audits
			// inside the card worker so Shutdown deadlines are never stalled (fixes S-P2-01).
			tk := task.ticket
			if latest, ok := s.gate.Peek(tk.ID); ok {
				tk = latest
			}
			if tk.Status == StatusPending || tk.Status == "" {
				s.clearCardSyncInFlight(tk.ID)
				continue
			}
			failedAttempted, retryable := s.updateSentCards(s.lifeCtx, tk, formatSlackStatusLine(tk))
			if failedAttempted == 0 && retryable > 0 && s.lifeCtx.Err() == nil {
				// A parallel Notify tracked another channel ref while we updated earlier channels.
				failedAttempted, retryable = s.updateSentCards(s.lifeCtx, tk, formatSlackStatusLine(tk))
			}
			if retryable > 0 && s.lifeCtx.Err() == nil {
				shift := task.attempt
				if shift >= maxSlackCardRetries {
					shift = maxSlackCardRetries - 1
				}
				delay := time.Duration(150*(1<<shift)) * time.Millisecond
				nextTask := cardSyncTask{ticket: tk, attempt: task.attempt + 1}
				s.cardWG.Add(1)
				go func() {
					defer s.cardWG.Done()
					timer := time.NewTimer(delay)
					defer timer.Stop()
					select {
					case <-s.lifeCtx.Done():
						return
					case <-timer.C:
						select {
						case s.cardCh <- nextTask:
						case <-s.lifeCtx.Done():
						default:
							s.clearCardSyncInFlight(tk.ID)
						}
					}
				}()
			} else {
				s.clearCardSyncInFlight(tk.ID)
			}
		}
	}
}

func (s *SlackBot) clearCardSyncInFlight(ticketID string) {
	s.mu.Lock()
	delete(s.cardSyncInFlight, ticketID)
	s.mu.Unlock()
}

func (s *SlackBot) hasEligibleRefsLocked(ticketID string, ver uint64) bool {
	maxAttempts := 1 + maxSlackCardRetries
	for _, ref := range s.sentByID[ticketID] {
		if ref.lastSyncVersion < ver || ref.syncAttempts < maxAttempts {
			return true
		}
	}
	return false
}

func (s *SlackBot) enqueueCardUpdate(tk Ticket) {
	if tk.ID == "" || tk.Status == "" || tk.Status == StatusPending || s.lifeCtx.Err() != nil {
		return
	}
	s.mu.Lock()
	if !s.hasEligibleRefsLocked(tk.ID, tk.Version) || s.cardSyncInFlight[tk.ID] {
		s.mu.Unlock()
		return
	}
	s.cardSyncInFlight[tk.ID] = true
	s.mu.Unlock()

	select {
	case s.cardCh <- cardSyncTask{ticket: tk, attempt: 0}:
	default:
		s.clearCardSyncInFlight(tk.ID)
		s.logger.Warn("slack: card update queue full; dropping update", "ticket_id", tk.ID)
	}
}

func (s *SlackBot) stopAccepting() {
	s.acceptStopOnce.Do(func() {
		s.mu.Lock()
		s.accepting = false
		close(s.decisionCh)
		s.mu.Unlock()
		s.runCancel()
		go func() {
			s.decisionWG.Wait()
			close(s.decisionDone)
		}()
	})
}

func (s *SlackBot) startStopCardWorkers() {
	s.lifeStopOnce.Do(func() {
		s.lifeCancel()
		go func() {
			s.cardWG.Wait()
			close(s.cardDone)
		}()
	})
}

func (s *SlackBot) drainUnstartedDecisions() int {
	dropped := 0
	for {
		task, ok := <-s.decisionCh
		if !ok {
			break
		}
		dropped++
		s.clearInFlightDecision(task.ticketID)
		s.failedDecisions.Add(1)
		s.logger.Warn("slack: dropped queued decision on shutdown timeout", "ticket_id", task.ticketID, "action", task.action)
		if task.done != nil {
			task.done <- slackDecisionResult{message: "shutdown timed out", err: ErrGateClosed}
		}
	}
	return dropped
}

// Shutdown performs two-phase graceful shutdown while enforcing ctx across BOTH
// decision draining AND card-worker termination:
//  1. Stops accepting new Socket Mode / HTTP interactive decisions and stops Run().
//  2. Waits up to ctx for all already-accepted queued decisions to finish auditing
//     and executing (explicitly draining, counting, and reporting any unstarted
//     tasks if ctx expires).
//  3. Cancels outbound card-sync workers and waits up to ctx for clean exit
//     (fixes V-P1-01 & S-P2-01).
func (s *SlackBot) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.stopAccepting()

	var errs []error
	select {
	case <-s.decisionDone:
	case <-ctx.Done():
		dropped := s.drainUnstartedDecisions()
		errs = append(errs, fmt.Errorf("hitl/slack: shutdown timed out draining decisions (dropped_queued=%d): %w", dropped, ctx.Err()))
	}

	s.startStopCardWorkers()
	select {
	case <-s.cardDone:
	case <-ctx.Done():
		errs = append(errs, fmt.Errorf("hitl/slack: shutdown timed out waiting for card workers: %w", ctx.Err()))
	}
	return errors.Join(errs...)
}

// Close stops Run() and new admissions, drains all already-accepted queued
// decisions cleanly, and stops background card sync workers (fixes F-P1-04 & V-P1-01).
func (s *SlackBot) Close() {
	_ = s.Shutdown(context.Background())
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
	fallback := buildSlackFallbackText(ticket)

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
			if latest, ok := s.gate.Peek(ticket.ID); ok && latest.Status != StatusPending {
				s.enqueueCardUpdate(latest)
			}
		}
	}
	return errors.Join(errs...)
}

// Run starts the outbound-only Slack Socket Mode loop until either ctx is
// canceled or Close() is invoked.
func (s *SlackBot) Run(ctx context.Context) error {
	if s.appToken == "" {
		return errors.New("hitl/slack: Socket Mode requires AppToken (xapp-...)")
	}
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	stopRunBridge := context.AfterFunc(s.runCtx, runCancel)
	defer stopRunBridge()

	backoff := time.Second
	for {
		if runCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return context.Canceled
		}
		err := s.runSocketSession(runCtx)
		if runCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return context.Canceled
		}
		// Planned Slack disconnect ("type":"disconnect") reconnects immediately;
		// unexpected EOF or network error applies exponential backoff (fixes F-P2-02).
		if errors.Is(err, errSlackPlannedDisconnect) {
			backoff = time.Second
			continue
		}
		s.logger.Warn("slack: socket mode session ended unexpectedly; backing off", "backoff", backoff.String(), "err", s.redactErr(err))
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-runCtx.Done():
			timer.Stop()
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
				return errSlackUnexpectedEOF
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

		// For interactive envelopes, reliably admit the decision task BEFORE sending
		// the Socket Mode ACK so a saturated queue withholds ACK and lets Slack retry
		// instead of silently losing an acknowledged click (fixes V-P1-02).
		shouldAck := env.EnvelopeID != ""
		if env.Type == "interactive" {
			task, _, ok := s.parseInteractiveTask(env.Payload)
			if ok {
				if _, qerr := s.enqueueDecision(task); qerr != nil {
					shouldAck = false
					s.logger.Warn("slack: withholding Socket Mode ACK because decision queue could not admit task",
						"envelope_id", env.EnvelopeID, "ticket_id", task.ticketID, "err", qerr)
					if errors.Is(qerr, ErrGateClosed) {
						return context.Canceled
					}
				}
			}
		}

		if shouldAck {
			ack, _ := json.Marshal(map[string]string{"envelope_id": env.EnvelopeID})
			if werr := ws.WriteTextMessage(ack); werr != nil {
				return fmt.Errorf("ack envelope: %w", werr)
			}
		}
		if env.Type == "disconnect" {
			return errSlackPlannedDisconnect
		}
	}
}

// InteractionHandler returns an http.Handler for Slack Interactivity HTTP
// callbacks (POST application/x-www-form-urlencoded with `payload=...`),
// enforcing Slack's HMAC-SHA256 signature and 5-minute anti-replay window.
// The ACK deadline is anchored at handler entry and validation uses pure
// in-memory Gate.Peek (zero synchronous expiration/audit I/O) so HTTP 200 ACK
// always returns within Slack's 3s deadline while preserving strict
// audit-before-publish invariants (fixes F-P1-05, RC-P1-04 & V-P1-03).
func (s *SlackBot) InteractionHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ackDeadline := time.Now().Add(s.ackBudget)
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

		task, immediateMsg, ok := s.parseInteractiveTask([]byte(payloadRaw))
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": immediateMsg})
			return
		}

		task.done = make(chan slackDecisionResult, 1)
		inProgress, qerr := s.enqueueDecision(task)
		if qerr != nil {
			http.Error(w, qerr.Error(), http.StatusServiceUnavailable)
			return
		}
		if inProgress {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "in_progress", "message": "decision already in progress"})
			return
		}

		remaining := time.Until(ackDeadline)
		if remaining <= 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "queued", "message": "decision queued for audit and processing"})
			return
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case res := <-task.done:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": res.message})
		case <-timer.C:
			// Slow audit is still running in the background worker; ACK Slack within
			// its 3-second budget without publishing Approved early.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "queued", "message": "decision queued for audit and processing"})
		case <-r.Context().Done():
			return
		}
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

func (s *SlackBot) parseInteractiveTask(raw []byte) (slackDecisionTask, string, bool) {
	var p slackInteractivePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		s.logger.Warn("slack: decode interactive payload failed", "err", err)
		return slackDecisionTask{}, "invalid payload", false
	}
	if p.Type != "block_actions" || len(p.Actions) == 0 {
		return slackDecisionTask{}, "ignored", false
	}

	channelID := strings.TrimSpace(p.Channel.ID)
	userID := strings.TrimSpace(p.User.ID)
	if !s.isAuthorized(channelID, userID) {
		s.logger.Warn("slack: rejected unauthorized approval click", "channel_id", channelID, "user_id", userID)
		return slackDecisionTask{}, "unauthorized", false
	}

	act := p.Actions[0]
	action, ticketID, intentTag, ok := parseCallbackData(act.Value)
	if !ok {
		return slackDecisionTask{}, "unrecognized action", false
	}
	if action != "approve" && action != "deny" {
		return slackDecisionTask{}, "unsupported action", false
	}

	// Pure in-memory lookup (zero synchronous expiration/audit I/O) keeps Slack's
	// HTTP ACK path strictly bounded regardless of other expired tickets (fixes V-P1-03).
	existing, found := s.gate.Peek(ticketID)
	if !found {
		return slackDecisionTask{}, "ticket not found", false
	}
	if intentShortTag(existing.IntentHash) != intentTag {
		s.logger.Warn("slack: callback intent hash tag mismatch", "ticket_id", ticketID, "channel_id", channelID, "user_id", userID)
		return slackDecisionTask{}, "intent mismatch", false
	}

	return slackDecisionTask{
		action:   action,
		ticketID: ticketID,
		actor:    formatSlackActor(p.User.Username, p.User.Name, userID, channelID),
	}, "", true
}

func (s *SlackBot) enqueueDecision(task slackDecisionTask) (alreadyInProgress bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.accepting {
		s.failedDecisions.Add(1)
		s.closedRejects.Add(1)
		return false, ErrGateClosed
	}
	if _, dup := s.inFlightDec[task.ticketID]; dup {
		return true, nil
	}
	select {
	case s.decisionCh <- task:
		s.inFlightDec[task.ticketID] = struct{}{}
		return false, nil
	default:
		s.failedDecisions.Add(1)
		s.logger.Warn("slack: decision queue full; rejecting interactive callback", "ticket_id", task.ticketID)
		return false, errSlackDecisionQueueFull
	}
}

func (s *SlackBot) dispatchInteractiveAsync(raw []byte) {
	task, _, ok := s.parseInteractiveTask(raw)
	if !ok {
		return
	}
	if _, err := s.enqueueDecision(task); err != nil {
		s.logger.Warn("slack: socket mode interactive dispatch failed", "ticket_id", task.ticketID, "err", err)
	}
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

func (s *SlackBot) updateSentCards(ctx context.Context, tk Ticket, statusLine string) (failedAttempted int, retryableRemaining int) {
	maxAttempts := 1 + maxSlackCardRetries
	s.mu.Lock()
	cur := s.sentByID[tk.ID]
	var toAttempt []sentSlackMsg
	for i := range cur {
		if cur[i].lastSyncVersion < tk.Version {
			cur[i].lastSyncVersion = tk.Version
			cur[i].syncAttempts = 0
		}
		if cur[i].syncAttempts < maxAttempts {
			cur[i].syncAttempts++
			toAttempt = append(toAttempt, cur[i])
		}
	}
	s.mu.Unlock()

	if len(toAttempt) == 0 {
		return 0, 0
	}
	callCtx, cancel := context.WithTimeout(ctx, defaultSlackAPITimeout)
	defer cancel()

	type msgKey struct {
		ch string
		ts string
	}
	succeeded := make(map[msgKey]struct{}, len(toAttempt))
	for _, ref := range toAttempt {
		blocks := buildSlackTicketBlocks(ref.Ticket, statusLine)
		if err := s.callSlackAPI(callCtx, s.botToken, "chat.update", map[string]any{
			"channel": ref.Channel,
			"ts":      ref.TS,
			"text":    statusLine,
			"blocks":  blocks,
		}, nil); err != nil {
			s.logger.Warn("slack: chat.update failed", "ticket_id", tk.ID, "channel", ref.Channel, "attempt", ref.syncAttempts, "err", s.redactErr(err))
			failedAttempted++
		} else {
			succeeded[msgKey{ch: ref.Channel, ts: ref.TS}] = struct{}{}
		}
	}

	s.mu.Lock()
	latest := s.sentByID[tk.ID]
	var kept []sentSlackMsg
	for _, item := range latest {
		if _, ok := succeeded[msgKey{ch: item.Channel, ts: item.TS}]; ok {
			continue
		}
		kept = append(kept, item)
		if item.lastSyncVersion < tk.Version || item.syncAttempts < maxAttempts {
			retryableRemaining++
		}
	}
	if len(kept) == 0 {
		delete(s.sentByID, tk.ID)
	} else {
		s.sentByID[tk.ID] = kept
	}
	s.mu.Unlock()
	return failedAttempted, retryableRemaining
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

	// Explicit N+1 bounded read catches oversized/truncated responses (fixes F-P2-06).
	raw, err := readBoundedHTTPBody(resp.Body, 4<<20)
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

func formatSlackStatusLine(t Ticket) string {
	note := escapeAndCapSlackMrkdwn(t.DecisionNote, 200)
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
		return fmt.Sprintf(":information_source: Status: *%s*", escapeAndCapSlackMrkdwn(strings.ToUpper(string(t.Status)), 32))
	}
}

func buildSlackFallbackText(t Ticket) string {
	amt := FormatAmountWithCurrency(t.AmountDisplay, t.Currency)
	prefix := fmt.Sprintf("WireFuse Approval Required: %s", truncateUTF8(t.ID, 48))
	if amt != "" {
		prefix += " (" + amt + ")"
	}
	reqPart := fmt.Sprintf(" %s %s%s", truncateUTF8(t.Method, 16), truncateUTF8(t.Host, 80), truncateUTF8(t.Path, 80))
	return truncateUTF8(prefix+reqPart, maxSlackFallbackRunes)
}

// buildSlackTicketBlocks constructs Block Kit approval cards while bounding
// every section field strictly under Slack's 2,000-character limit and
// preserving the full formatted amount (fixes F-P2-04 & RC-P2-05).
func buildSlackTicketBlocks(t Ticket, finalStatus string) []map[string]any {
	fields := []map[string]any{
		{"type": "mrkdwn", "text": fmt.Sprintf("*Ticket:*\n`%s`", escapeAndCapSlackMrkdwn(t.ID, 64))},
		{"type": "mrkdwn", "text": fmt.Sprintf("*Service:*\n%s", escapeAndCapSlackMrkdwn(t.Service, 128))},
	}
	if t.AgentID != "" {
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*Agent:*\n`%s`", escapeAndCapSlackMrkdwn(t.AgentID, 64)),
		})
	}
	if t.AmountDisplay != "" {
		// FormatAmountWithCurrency caps Currency independently so the actual amount is never cut off.
		amtStr := escapeAndCapSlackMrkdwn(FormatAmountWithCurrency(t.AmountDisplay, t.Currency), 128)
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*Amount:*\n*%s*", amtStr),
		})
	}
	if t.Payee != "" {
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*Payee:*\n`%s`", escapeAndCapSlackMrkdwn(t.Payee, 160)),
		})
	}
	reqSummary := fmt.Sprintf("%s %s%s", truncateUTF8(t.Method, 16), truncateUTF8(t.Host, 128), truncateUTF8(t.Path, 240))
	fields = append(fields,
		map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Request:*\n`%s`", escapeAndCapSlackMrkdwn(reqSummary, 400))},
		map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*Expires:*\n%s", t.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC"))},
	)

	reasonText := fmt.Sprintf("*Reason:* %s\n*Intent Hash:* `%s`",
		escapeAndCapSlackMrkdwn(t.Reason, 400),
		escapeAndCapSlackMrkdwn(formatIntentPreview(t.IntentHash), 64))
	if len([]rune(reasonText)) > maxSlackSectionRunes {
		reasonText = truncateUTF8(reasonText, maxSlackSectionRunes)
	}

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
				"text": reasonText,
			},
		},
	}

	if finalStatus != "" {
		blocks = append(blocks, map[string]any{
			"type": "context",
			"elements": []map[string]any{
				{"type": "mrkdwn", "text": truncateUTF8(finalStatus, 500)},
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

func escapeAndCapSlackMrkdwn(s string, maxRunes int) string {
	s = truncateUTF8(s, maxRunes)
	esc := escapeSlackMrkdwn(s)
	if len([]rune(esc)) <= maxRunes {
		return esc
	}
	// Escaping expanded '&'/'<'/'>': shrink raw input until escaped length fits cleanly.
	runes := []rune(s)
	hi := len(runes)
	lo := 0
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := escapeSlackMrkdwn(truncateUTF8(string(runes[:mid]), mid))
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
		cand := escapeSlackMrkdwn(string(runes[:lo])) + "..."
		for len([]rune(cand)) > maxRunes && lo > 0 {
			lo--
			cand = escapeSlackMrkdwn(string(runes[:lo])) + "..."
		}
		return cand
	}
	return escapeSlackMrkdwn(string(runes[:lo]))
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
