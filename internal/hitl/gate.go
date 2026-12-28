package hitl

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// ApprovalHeader allows an agent retrying an async escalated call to
	// reference its approval ticket explicitly. WireFuse still strictly verifies
	// that the ticket's IntentHash matches the retried request byte-for-byte.
	ApprovalHeader = "X-WireFuse-Approval-ID"
)

var (
	ErrIntentMismatch  = errors.New("hitl: approval intent hash mismatch")
	ErrGrantConsumed   = errors.New("hitl: single-use approval grant already consumed")
	ErrGrantExpired    = errors.New("hitl: approval grant expired")
	ErrApprovalDenied  = errors.New("hitl: approval denied by operator")
	ErrApprovalTimeout = errors.New("hitl: approval timed out")
	ErrTicketNotFound  = errors.New("hitl: approval ticket not found")
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusApproved Status = "approved"
	StatusDenied   Status = "denied"
	StatusConsumed Status = "consumed"
	StatusExpired  Status = "expired"
)

// Ticket represents a single escalated action bound cryptographically to one
// exact canonical IntentHash.
type Ticket struct {
	ID            string    `json:"id"`
	Service       string    `json:"service"`
	Method        string    `json:"method"`
	Host          string    `json:"host"`
	Path          string    `json:"path"`
	IntentHash    string    `json:"intent_hash"`
	AmountMinor   *int64    `json:"amount_minor,omitempty"`
	AmountDisplay string    `json:"amount_display,omitempty"`
	Payee         string    `json:"payee,omitempty"`
	Currency      string    `json:"currency,omitempty"`
	Reason        string    `json:"reason"`
	Status        Status    `json:"status"`
	DecisionNote  string    `json:"decision_note,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`

	done chan struct{}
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

// Request describes an escalated call entering the HITL gate.
type Request struct {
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

// Gate manages per-intent single-use human approvals. Unlike session-wide
// domain/method approvals, every grant in Gate is cryptographically bound to
// exactly one IntentHash and atomically consumed on first execution.
type Gate struct {
	mu       sync.Mutex
	ttl      time.Duration
	mode     string // "hold" or "async"
	notifier Notifier
	now      func() time.Time

	byID      map[string]*Ticket
	byIntent  map[string][]*Ticket // intentHash -> tickets
	adminAuth string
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
		ttl:      ttl,
		mode:     mode,
		notifier: notifier,
		now:      time.Now,
		byID:     make(map[string]*Ticket),
		byIntent: make(map[string][]*Ticket),
	}
}

// SetAdminToken sets an optional bearer token protecting the HTTP AdminHandler.
func (g *Gate) SetAdminToken(token string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.adminAuth = token
}

// Authorize checks for a valid unused single-use grant bound to req.IntentHash.
// If req.ApprovalID is supplied and belongs to a DIFFERENT IntentHash, Authorize
// fails closed with ErrIntentMismatch.
func (g *Gate) Authorize(ctx context.Context, req Request) Outcome {
	now := g.now().UTC()
	g.mu.Lock()
	g.expireLocked(now)

	// 1. If caller explicitly passed X-WireFuse-Approval-ID, strictly verify binding!
	if req.ApprovalID != "" {
		t, ok := g.byID[req.ApprovalID]
		if !ok {
			g.mu.Unlock()
			return Outcome{Err: ErrTicketNotFound}
		}
		if t.IntentHash != req.IntentHash {
			cp := *t
			g.mu.Unlock()
			return Outcome{Ticket: cp, Err: fmt.Errorf("%w: ticket %s bound to %s, request has %s", ErrIntentMismatch, t.ID, shortHash(t.IntentHash), shortHash(req.IntentHash))}
		}
		switch t.Status {
		case StatusApproved:
			t.Status = StatusConsumed
			cp := *t
			g.mu.Unlock()
			return Outcome{Approved: true, Ticket: cp}
		case StatusConsumed:
			cp := *t
			g.mu.Unlock()
			return Outcome{Ticket: cp, Err: ErrGrantConsumed}
		case StatusDenied:
			cp := *t
			g.mu.Unlock()
			return Outcome{Ticket: cp, Err: ErrApprovalDenied}
		case StatusExpired:
			cp := *t
			g.mu.Unlock()
			return Outcome{Ticket: cp, Err: ErrGrantExpired}
		case StatusPending:
			if g.mode == "async" {
				cp := *t
				g.mu.Unlock()
				return Outcome{Pending: true, Ticket: cp}
			}
			// Hold mode: wait on this exact pending ticket.
			ch := t.done
			exp := t.ExpiresAt
			g.mu.Unlock()
			return g.waitForDecision(ctx, t.ID, ch, exp)
		}
	}

	// 2. Check for an existing unused Approved grant matching exact IntentHash.
	for _, t := range g.byIntent[req.IntentHash] {
		if t.Status == StatusApproved {
			t.Status = StatusConsumed
			cp := *t
			g.mu.Unlock()
			return Outcome{Approved: true, Ticket: cp}
		}
	}

	// 3. In async mode, deduplicate an already-pending ticket for the exact IntentHash.
	if g.mode == "async" {
		for _, t := range g.byIntent[req.IntentHash] {
			if t.Status == StatusPending {
				cp := *t
				g.mu.Unlock()
				return Outcome{Pending: true, Ticket: cp}
			}
		}
	}

	// 4. Mint a new pending ticket bound strictly to req.IntentHash.
	ticket := &Ticket{
		ID:            newTicketID(),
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
	g.byID[ticket.ID] = ticket
	g.byIntent[ticket.IntentHash] = append(g.byIntent[ticket.IntentHash], ticket)
	snapshot := *ticket
	notifier := g.notifier
	mode := g.mode
	g.mu.Unlock()

	if notifier != nil {
		_ = notifier.Notify(ctx, snapshot)
	}

	if mode == "async" {
		return Outcome{Pending: true, Ticket: snapshot}
	}
	return g.waitForDecision(ctx, ticket.ID, ticket.done, ticket.ExpiresAt)
}

func (g *Gate) waitForDecision(ctx context.Context, id string, done <-chan struct{}, expiresAt time.Time) Outcome {
	waitDur := time.Until(expiresAt)
	if waitDur < 0 {
		waitDur = 0
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		g.mu.Lock()
		if t, ok := g.byID[id]; ok && t.Status == StatusPending {
			t.Status = StatusExpired
			cp := *t
			g.mu.Unlock()
			return Outcome{Ticket: cp, Err: ErrApprovalTimeout}
		}
		g.mu.Unlock()
	case <-ctx.Done():
		g.mu.Lock()
		var cp Ticket
		if t, ok := g.byID[id]; ok {
			if t.Status == StatusPending {
				t.Status = StatusExpired
			}
			cp = *t
		}
		g.mu.Unlock()
		return Outcome{Ticket: cp, Err: ctx.Err()}
	}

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
		return Outcome{Approved: true, Ticket: *t}
	case StatusDenied:
		return Outcome{Ticket: *t, Err: ErrApprovalDenied}
	default:
		return Outcome{Ticket: *t, Err: ErrGrantExpired}
	}
}

// Approve transitions a pending ticket to approved (single-use grant for its
// exact IntentHash) and wakes any waiting hold-mode request.
func (g *Gate) Approve(id, note string) (Ticket, error) {
	return g.decide(id, StatusApproved, note)
}

// Deny rejects a pending ticket and wakes any waiting hold-mode request.
func (g *Gate) Deny(id, note string) (Ticket, error) {
	return g.decide(id, StatusDenied, note)
}

func (g *Gate) decide(id string, next Status, note string) (Ticket, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.expireLocked(g.now().UTC())
	t, ok := g.byID[id]
	if !ok {
		return Ticket{}, ErrTicketNotFound
	}
	if t.Status != StatusPending {
		return *t, fmt.Errorf("hitl: ticket %s is already %s", id, t.Status)
	}
	t.Status = next
	t.DecisionNote = note
	close(t.done)
	return *t, nil
}

// ListPending returns snapshots of all currently pending tickets.
func (g *Gate) ListPending() []Ticket {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.expireLocked(g.now().UTC())
	var out []Ticket
	for _, t := range g.byID {
		if t.Status == StatusPending {
			out = append(out, *t)
		}
	}
	return out
}

func (g *Gate) expireLocked(now time.Time) {
	for _, t := range g.byID {
		if (t.Status == StatusPending || t.Status == StatusApproved) && now.After(t.ExpiresAt) {
			wasPending := t.Status == StatusPending
			t.Status = StatusExpired
			if wasPending {
				close(t.done)
			}
		}
	}
}

// AdminHandler exposes a loopback HTTP API for CLI / dashboard / bot operators
// to list pending approvals and approve or deny individual tickets.
func (g *Gate) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		token := g.adminAuth
		g.mu.Unlock()
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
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
			var body struct {
				Note string `json:"note"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)

			var (
				t   Ticket
				err error
			)
			switch action {
			case "approve":
				t, err = g.Approve(id, body.Note)
			case "deny":
				t, err = g.Deny(id, body.Note)
			default:
				http.Error(w, `{"error":"unknown action"}`, http.StatusNotFound)
				return
			}
			if err != nil {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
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
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "apr_" + hex.EncodeToString(b[:])
}

func shortHash(h string) string {
	if len(h) > 19 {
		return h[:19]
	}
	return h
}
