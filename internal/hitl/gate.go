package hitl

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// ApprovalHeader allows an agent retrying an async escalated call to
	// reference its approval ticket explicitly. WireFuse still strictly verifies
	// that the ticket's IntentHash matches the retried request byte-for-byte.
	ApprovalHeader = "X-WireFuse-Approval-ID"

	defaultMaxPendingTickets  = 1024
	defaultMaxTerminalTickets = 1024
	defaultTerminalRetention  = 10 * time.Minute
	maxAdminBodyBytes         = 64 << 10 // 64 KiB
	maxDecisionNoteLen        = 512
)

var (
	ErrIntentMismatch  = errors.New("hitl: approval intent hash mismatch")
	ErrGrantConsumed   = errors.New("hitl: single-use approval grant already consumed")
	ErrGrantExpired    = errors.New("hitl: approval grant expired")
	ErrApprovalDenied  = errors.New("hitl: approval denied by operator")
	ErrApprovalTimeout = errors.New("hitl: approval timed out")
	ErrTicketNotFound  = errors.New("hitl: approval ticket not found")
	ErrTooManyPending  = errors.New("hitl: pending approval queue is full (fail-closed)")
)

type Status string

const (
	StatusPending   Status = "pending"
	StatusApproved  Status = "approved"
	StatusDenied    Status = "denied"
	StatusConsumed  Status = "consumed"
	StatusExpired   Status = "expired"
	StatusCancelled Status = "cancelled"
)

// Ticket represents a single escalated action bound cryptographically to one
// exact canonical IntentHash.
type Ticket struct {
	ID            string     `json:"id"`
	RequestID     string     `json:"request_id,omitempty"`
	Service       string     `json:"service"`
	Method        string     `json:"method"`
	Host          string     `json:"host"`
	Path          string     `json:"path"`
	IntentHash    string     `json:"intent_hash"`
	AmountMinor   *int64     `json:"amount_minor,omitempty"`
	AmountDisplay string     `json:"amount_display,omitempty"`
	Payee         string     `json:"payee,omitempty"`
	Currency      string     `json:"currency,omitempty"`
	Reason        string     `json:"reason"`
	Status        Status     `json:"status"`
	DecisionNote  string     `json:"decision_note,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	DecidedAt     *time.Time `json:"decided_at,omitempty"`

	done    chan struct{}
	waiters int
}

func (t *Ticket) isTerminal() bool {
	switch t.Status {
	case StatusDenied, StatusConsumed, StatusExpired, StatusCancelled:
		return true
	default:
		return false
	}
}

// Notifier receives newly created pending approval tickets (CLI, Webhook, Telegram, etc.).
type Notifier interface {
	Notify(ctx context.Context, ticket Ticket) error
}

// NotifierFunc adapts a plain function into a Notifier.
type NotifierFunc func(ctx context.Context, ticket Ticket) error

func (f NotifierFunc) Notify(ctx context.Context, ticket Ticket) error {
	return f(ctx, ticket)
}

// MultiNotifier fans out a newly created approval ticket to multiple notifiers.
// Each notifier is invoked independently so one failing channel cannot block
// delivery to others.
type MultiNotifier struct {
	Notifiers []Notifier
}

func (m *MultiNotifier) Notify(ctx context.Context, ticket Ticket) error {
	if m == nil {
		return nil
	}
	var errs []error
	for _, n := range m.Notifiers {
		if n == nil {
			continue
		}
		if err := n.Notify(ctx, ticket); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// AuditSink records durable approval lifecycle events (APPROVAL_CREATED,
// APPROVAL_APPROVED, APPROVAL_DENIED, APPROVAL_EXPIRED, APPROVAL_CANCELLED).
type AuditSink func(eventType string, ticket Ticket)

// Request describes an escalated call entering the HITL gate.
type Request struct {
	RequestID     string
	Service       string
	Method        string
	Host          string
	Path          string
	IntentHash    string
	AmountMinor   *int64
	AmountDisplay string
	Payee         string
	Currency      string
	Reason        string
	ApprovalID    string // optional X-WireFuse-Approval-ID header from agent
}

// Outcome describes the result of Gate.Authorize.
type Outcome struct {
	Approved bool
	Pending  bool
	Ticket   Ticket
	Err      error
}

type auditEmission struct {
	eventType string
	ticket    Ticket
}

// Gate manages per-intent single-use human approvals. Unlike session-wide
// domain/method approvals, every grant in Gate is cryptographically bound to
// exactly one IntentHash and atomically consumed on first execution.
type Gate struct {
	mu                sync.Mutex
	ttl               time.Duration
	mode              string // "hold" or "async"
	notifier          Notifier
	auditSink         AuditSink
	now               func() time.Time
	maxPending        int
	maxTerminal       int
	terminalRetention time.Duration

	byID      map[string]*Ticket
	byIntent  map[string][]*Ticket // intentHash -> tickets
	adminAuth string

	notifyCh   chan Ticket
	notifyWG   sync.WaitGroup
	notifyStop chan struct{}
	closeOnce  sync.Once
}

// NewGate creates a HITL Gate with the given TTL, mode ("hold" or "async"), and
// optional notifier.
func NewGate(ttl time.Duration, mode string, notifier Notifier) *Gate {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if mode != "hold" && mode != "async" {
		mode = "hold"
	}
	return &Gate{
		ttl:               ttl,
		mode:              mode,
		notifier:          notifier,
		now:               time.Now,
		maxPending:        defaultMaxPendingTickets,
		maxTerminal:       defaultMaxTerminalTickets,
		terminalRetention: defaultTerminalRetention,
		byID:              make(map[string]*Ticket),
		byIntent:          make(map[string][]*Ticket),
	}
}

// EnableAsyncNotify starts a bounded background worker pool for outbound
// approval notifications so slow webhooks/bots never stall proxy responses.
func (g *Gate) EnableAsyncNotify(workers, queueSize int) {
	if workers <= 0 {
		workers = 2
	}
	if queueSize <= 0 {
		queueSize = 128
	}
	g.mu.Lock()
	if g.notifyCh != nil {
		g.mu.Unlock()
		return
	}
	ch := make(chan Ticket, queueSize)
	stop := make(chan struct{})
	g.notifyCh = ch
	g.notifyStop = stop
	g.mu.Unlock()

	for i := 0; i < workers; i++ {
		g.notifyWG.Add(1)
		go func() {
			defer g.notifyWG.Done()
			for {
				select {
				case tk, ok := <-ch:
					if !ok {
						return
					}
					g.mu.Lock()
					n := g.notifier
					g.mu.Unlock()
					if n != nil {
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						_ = n.Notify(ctx, tk)
						cancel()
					}
				case <-stop:
					return
				}
			}
		}()
	}
}

// Close cancels all pending wait channels and stops any background notification
// workers. Safe for repeated calls.
func (g *Gate) Close() {
	g.closeOnce.Do(func() {
		now := g.now().UTC()
		g.mu.Lock()
		var audits []auditEmission
		for _, t := range g.byID {
			if t.Status == StatusPending {
				if g.transitionPendingLocked(t, StatusCancelled, "gate shutting down", now) {
					audits = append(audits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: *t})
				}
			}
		}
		stop := g.notifyStop
		g.notifyStop = nil
		g.notifyCh = nil
		sink := g.auditSink
		g.mu.Unlock()

		emitAudits(sink, audits)
		if stop != nil {
			close(stop)
			g.notifyWG.Wait()
		}
	})
}

// SetAdminToken sets an optional bearer token protecting the HTTP AdminHandler.
func (g *Gate) SetAdminToken(token string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.adminAuth = token
}

// SetNotifier replaces the ticket notifier used when new tickets are minted.
func (g *Gate) SetNotifier(n Notifier) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.notifier = n
}

// SetAuditSink installs a callback invoked whenever tickets are created or
// change lifecycle state.
func (g *Gate) SetAuditSink(sink AuditSink) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.auditSink = sink
}

// Authorize checks for a valid unused single-use grant bound to req.IntentHash.
// If req.ApprovalID is supplied and belongs to a DIFFERENT IntentHash, Authorize
// fails closed with ErrIntentMismatch.
func (g *Gate) Authorize(ctx context.Context, req Request) Outcome {
	now := g.now().UTC()
	g.mu.Lock()
	expiredAudits := g.pruneLocked(now)
	sink := g.auditSink

	// 1. If caller explicitly passed X-WireFuse-Approval-ID, strictly verify binding!
	if req.ApprovalID != "" {
		t, ok := g.byID[req.ApprovalID]
		if !ok {
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Err: ErrTicketNotFound}
		}
		if t.IntentHash != req.IntentHash {
			cp := *t
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Ticket: cp, Err: fmt.Errorf("%w: ticket %s bound to %s, request has %s", ErrIntentMismatch, t.ID, shortHash(t.IntentHash), shortHash(req.IntentHash))}
		}
		switch t.Status {
		case StatusApproved:
			t.Status = StatusConsumed
			ts := now
			t.DecidedAt = &ts
			cp := *t
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Approved: true, Ticket: cp}
		case StatusConsumed:
			cp := *t
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Ticket: cp, Err: ErrGrantConsumed}
		case StatusDenied:
			cp := *t
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Ticket: cp, Err: ErrApprovalDenied}
		case StatusExpired, StatusCancelled:
			cp := *t
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Ticket: cp, Err: ErrGrantExpired}
		case StatusPending:
			if g.mode == "async" {
				cp := *t
				g.mu.Unlock()
				emitAudits(sink, expiredAudits)
				return Outcome{Pending: true, Ticket: cp}
			}
			t.waiters++
			ch := t.done
			exp := t.ExpiresAt
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return g.waitForDecision(ctx, t.ID, ch, exp)
		}
	}

	// 2. Check for an existing unused Approved grant matching exact IntentHash.
	for _, t := range g.byIntent[req.IntentHash] {
		if t.Status == StatusApproved {
			t.Status = StatusConsumed
			ts := now
			t.DecidedAt = &ts
			cp := *t
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			return Outcome{Approved: true, Ticket: cp}
		}
	}

	// 3. In async mode, deduplicate an already-pending ticket for the exact IntentHash.
	if g.mode == "async" {
		for _, t := range g.byIntent[req.IntentHash] {
			if t.Status == StatusPending {
				cp := *t
				g.mu.Unlock()
				emitAudits(sink, expiredAudits)
				return Outcome{Pending: true, Ticket: cp}
			}
		}
	}

	// Enforce pending capacity cap (anti-flood DoS protection).
	if g.pendingCountLocked() >= g.maxPending {
		g.mu.Unlock()
		emitAudits(sink, expiredAudits)
		return Outcome{Err: ErrTooManyPending}
	}

	// 4. Mint a new pending ticket bound strictly to req.IntentHash.
	ticket := &Ticket{
		ID:            newTicketID(),
		RequestID:     req.RequestID,
		Service:       req.Service,
		Method:        req.Method,
		Host:          req.Host,
		Path:          req.Path,
		IntentHash:    req.IntentHash,
		AmountMinor:   req.AmountMinor,
		AmountDisplay: req.AmountDisplay,
		Payee:         req.Payee,
		Currency:      req.Currency,
		Reason:        req.Reason,
		Status:        StatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(g.ttl),
		done:          make(chan struct{}),
	}
	if g.mode == "hold" {
		ticket.waiters = 1
	}
	g.byID[ticket.ID] = ticket
	g.byIntent[ticket.IntentHash] = append(g.byIntent[ticket.IntentHash], ticket)
	snapshot := *ticket
	notifier := g.notifier
	notifyCh := g.notifyCh
	mode := g.mode
	g.mu.Unlock()

	emitAudits(sink, append(expiredAudits, auditEmission{eventType: "APPROVAL_CREATED", ticket: snapshot}))

	if notifier != nil {
		if notifyCh != nil {
			select {
			case notifyCh <- snapshot:
			default:
				// Bounded queue full: avoid stalling caller.
			}
		} else {
			_ = notifier.Notify(ctx, snapshot)
		}
	}

	if mode == "async" {
		// Re-read current ticket state under lock so we never return a stale
		// Pending snapshot if the ticket expired or was decided during Notify.
		g.mu.Lock()
		moreExpired := g.pruneLocked(g.now().UTC())
		cur, ok := g.byID[ticket.ID]
		var latest Ticket
		if ok {
			latest = *cur
		}
		g.mu.Unlock()
		emitAudits(sink, moreExpired)

		if !ok || latest.Status == StatusExpired || latest.Status == StatusCancelled {
			return Outcome{Ticket: latest, Err: ErrGrantExpired}
		}
		if latest.Status == StatusDenied {
			return Outcome{Ticket: latest, Err: ErrApprovalDenied}
		}
		return Outcome{Pending: true, Ticket: latest}
	}
	return g.waitForDecision(ctx, ticket.ID, ticket.done, ticket.ExpiresAt)
}

func (g *Gate) waitForDecision(ctx context.Context, id string, done <-chan struct{}, expiresAt time.Time) Outcome {
	defer func() {
		g.mu.Lock()
		if t, ok := g.byID[id]; ok && t.waiters > 0 {
			t.waiters--
		}
		g.mu.Unlock()
	}()

	waitDur := expiresAt.Sub(g.now().UTC())
	if waitDur < 0 {
		waitDur = 0
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		now := g.now().UTC()
		g.mu.Lock()
		var audits []auditEmission
		var cp Ticket
		if t, ok := g.byID[id]; ok {
			if g.transitionPendingLocked(t, StatusExpired, "approval timed out", now) {
				audits = append(audits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: *t})
			}
			cp = *t
		}
		sink := g.auditSink
		g.mu.Unlock()
		emitAudits(sink, audits)
		if cp.Status == StatusExpired {
			return Outcome{Ticket: cp, Err: ErrApprovalTimeout}
		}
	case <-ctx.Done():
		now := g.now().UTC()
		g.mu.Lock()
		var audits []auditEmission
		var cp Ticket
		if t, ok := g.byID[id]; ok {
			if g.transitionPendingLocked(t, StatusCancelled, "caller cancelled request", now) {
				audits = append(audits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: *t})
			}
			cp = *t
		}
		sink := g.auditSink
		g.mu.Unlock()
		emitAudits(sink, audits)
		return Outcome{Ticket: cp, Err: ctx.Err()}
	}

	now := g.now().UTC()
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.byID[id]
	if !ok {
		return Outcome{Err: ErrTicketNotFound}
	}
	switch t.Status {
	case StatusApproved:
		// Atomically consume immediately when resuming the held request so this
		// approval can never be replayed by any second request.
		t.Status = StatusConsumed
		ts := now
		t.DecidedAt = &ts
		return Outcome{Approved: true, Ticket: *t}
	case StatusDenied:
		return Outcome{Ticket: *t, Err: ErrApprovalDenied}
	case StatusCancelled:
		return Outcome{Ticket: *t, Err: context.Canceled}
	default:
		return Outcome{Ticket: *t, Err: ErrGrantExpired}
	}
}

// Approve transitions a pending ticket to approved (single-use grant for its
// exact IntentHash) and wakes any waiting hold-mode request.
func (g *Gate) Approve(id, note string) (Ticket, error) {
	return g.decide(id, StatusApproved, "APPROVAL_APPROVED", note)
}

// Deny rejects a pending ticket and wakes any waiting hold-mode request.
func (g *Gate) Deny(id, note string) (Ticket, error) {
	return g.decide(id, StatusDenied, "APPROVAL_DENIED", note)
}

func (g *Gate) decide(id string, next Status, auditEvent, note string) (Ticket, error) {
	note = sanitizeNote(note)
	now := g.now().UTC()

	g.mu.Lock()
	audits := g.pruneLocked(now)
	sink := g.auditSink

	t, ok := g.byID[id]
	if !ok {
		g.mu.Unlock()
		emitAudits(sink, audits)
		return Ticket{}, ErrTicketNotFound
	}
	if !g.transitionPendingLocked(t, next, note, now) {
		cp := *t
		g.mu.Unlock()
		emitAudits(sink, audits)
		return cp, fmt.Errorf("hitl: ticket %s is already %s", id, cp.Status)
	}
	cp := *t
	audits = append(audits, auditEmission{eventType: auditEvent, ticket: cp})
	g.mu.Unlock()

	emitAudits(sink, audits)
	return cp, nil
}

// transitionPendingLocked is the SINGLE authoritative state transition out of
// StatusPending. It guarantees t.done is closed exactly once under g.mu.
func (g *Gate) transitionPendingLocked(t *Ticket, next Status, note string, now time.Time) bool {
	if t == nil || t.Status != StatusPending {
		return false
	}
	t.Status = next
	if note != "" {
		t.DecisionNote = note
	}
	ts := now
	t.DecidedAt = &ts
	close(t.done)
	return true
}

// Get returns a snapshot of a ticket by ID with expiration evaluated.
func (g *Gate) Get(id string) (Ticket, bool) {
	g.mu.Lock()
	audits := g.pruneLocked(g.now().UTC())
	sink := g.auditSink
	t, ok := g.byID[id]
	var cp Ticket
	if ok {
		cp = *t
	}
	g.mu.Unlock()
	emitAudits(sink, audits)
	return cp, ok
}

// ListPending returns snapshots of all currently pending tickets.
func (g *Gate) ListPending() []Ticket {
	g.mu.Lock()
	audits := g.pruneLocked(g.now().UTC())
	sink := g.auditSink
	var out []Ticket
	for _, t := range g.byID {
		if t.Status == StatusPending {
			out = append(out, *t)
		}
	}
	g.mu.Unlock()
	emitAudits(sink, audits)
	return out
}

// IndexSizes returns the number of entries in byID and total entries across
// byIntent (for diagnostics and memory-retention tests).
func (g *Gate) IndexSizes() (byIDCount, byIntentTotal int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	byIDCount = len(g.byID)
	for _, list := range g.byIntent {
		byIntentTotal += len(list)
	}
	return byIDCount, byIntentTotal
}

func (g *Gate) pendingCountLocked() int {
	n := 0
	for _, t := range g.byID {
		if t.Status == StatusPending {
			n++
		}
	}
	return n
}

func (g *Gate) pruneLocked(now time.Time) []auditEmission {
	var audits []auditEmission
	var terminal []*Ticket

	for _, t := range g.byID {
		if (t.Status == StatusPending || t.Status == StatusApproved) && now.After(t.ExpiresAt) {
			if t.Status == StatusPending {
				if g.transitionPendingLocked(t, StatusExpired, "approval expired", now) {
					audits = append(audits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: *t})
				}
			} else {
				t.Status = StatusExpired
				ts := now
				t.DecidedAt = &ts
				audits = append(audits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: *t})
			}
		}
		if t.isTerminal() && t.waiters == 0 {
			terminal = append(terminal, t)
		}
	}

	// Evict terminal tickets past retention window first.
	cutoff := now.Add(-g.terminalRetention)
	var keptTerminal []*Ticket
	for _, t := range terminal {
		refTime := t.ExpiresAt
		if t.DecidedAt != nil && t.DecidedAt.After(refTime) {
			refTime = *t.DecidedAt
		}
		if refTime.Before(cutoff) {
			g.removeTicketLocked(t)
		} else {
			keptTerminal = append(keptTerminal, t)
		}
	}

	// Enforce bounded terminal ticket memory cap.
	if len(keptTerminal) > g.maxTerminal {
		sort.Slice(keptTerminal, func(i, j int) bool {
			return keptTerminal[i].CreatedAt.Before(keptTerminal[j].CreatedAt)
		})
		excess := len(keptTerminal) - g.maxTerminal
		for i := 0; i < excess; i++ {
			g.removeTicketLocked(keptTerminal[i])
		}
	}
	return audits
}

func (g *Gate) removeTicketLocked(t *Ticket) {
	delete(g.byID, t.ID)
	list := g.byIntent[t.IntentHash]
	if len(list) == 0 {
		return
	}
	out := list[:0]
	for _, item := range list {
		if item.ID != t.ID {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		delete(g.byIntent, t.IntentHash)
	} else {
		g.byIntent[t.IntentHash] = out
	}
}

func emitAudits(sink AuditSink, audits []auditEmission) {
	if sink == nil || len(audits) == 0 {
		return
	}
	for _, a := range audits {
		sink(a.eventType, a.ticket)
	}
}

// AdminHandler exposes a loopback HTTP API for CLI / dashboard / bot operators
// to list pending approvals and approve or deny individual tickets.
func (g *Gate) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		token := g.adminAuth
		g.mu.Unlock()
		if token != "" {
			expected := "Bearer " + token
			got := r.Header.Get("Authorization")
			if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/approvals" {
			_ = json.NewEncoder(w).Encode(map[string]any{"pending": g.ListPending()})
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/approvals/") {
			rest := strings.TrimPrefix(r.URL.Path, "/v1/approvals/")
			parts := strings.Split(rest, "/")
			if len(parts) != 2 {
				http.Error(w, `{"error":"invalid path"}`, http.StatusNotFound)
				return
			}
			id, action := parts[0], parts[1]

			r.Body = http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "request body too large or unreadable"})
				return
			}

			var body struct {
				Note string `json:"note"`
			}
			if len(bytes.TrimSpace(rawBody)) > 0 {
				dec := json.NewDecoder(bytes.NewReader(rawBody))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid JSON body: " + err.Error()})
					return
				}
			}

			var (
				t    Ticket
				derr error
			)
			switch action {
			case "approve":
				t, derr = g.Approve(id, body.Note)
			case "deny":
				t, derr = g.Deny(id, body.Note)
			default:
				http.Error(w, `{"error":"unknown action"}`, http.StatusNotFound)
				return
			}
			if derr != nil {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": derr.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(t)
			return
		}
		http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
	})
}

// WebhookNotifier POSTs pending approval tickets to an external webhook URL
// with an optional HMAC-SHA256 signature header (X-WireFuse-Signature).
type WebhookNotifier struct {
	URL    string
	Secret string
	Client *http.Client
}

func (wn *WebhookNotifier) Notify(ctx context.Context, ticket Ticket) error {
	if wn == nil || wn.URL == "" {
		return nil
	}
	payload, err := json.Marshal(ticket)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, wn.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if wn.Secret != "" {
		mac := hmac.New(sha256.New, []byte(wn.Secret))
		mac.Write(payload)
		req.Header.Set("X-WireFuse-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	client := wn.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("hitl: webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func newTicketID() string {
	var b [12]byte // 96-bit entropy -> "apr_" + 24 hex chars (fits Telegram 64-byte callback_data)
	_, _ = rand.Read(b[:])
	return "apr_" + hex.EncodeToString(b[:])
}

func shortHash(h string) string {
	if len(h) > 19 {
		return h[:19]
	}
	return h
}

func sanitizeNote(note string) string {
	note = strings.TrimSpace(note)
	if len(note) > maxDecisionNoteLen {
		note = note[:maxDecisionNoteLen]
	}
	var sb strings.Builder
	sb.Grow(len(note))
	for _, r := range note {
		if r < 0x20 && r != '\t' || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
