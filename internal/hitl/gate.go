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
	"sync/atomic"
	"time"
)

const (
	// ApprovalHeader allows an agent retrying an async escalated call to
	// reference its approval ticket explicitly. WireFuse still strictly verifies
	// that the ticket's IntentHash matches the retried request byte-for-byte.
	ApprovalHeader = "X-WireFuse-Approval-ID"

	defaultMaxPendingTickets  = 1024
	defaultMaxActiveTickets   = 1024
	defaultMaxTerminalTickets = 1024
	defaultTerminalRetention  = 10 * time.Minute
	maxAdminBodyBytes         = 64 << 10 // 64 KiB
	maxDecisionNoteLen        = 512
	maxDisplayCurrencyRunes   = 16
	maxDisplayAmountRunes     = 64
)

var (
	ErrIntentMismatch     = errors.New("hitl: approval intent hash mismatch")
	ErrGrantConsumed      = errors.New("hitl: single-use approval grant already consumed")
	ErrGrantExpired       = errors.New("hitl: approval grant expired")
	ErrApprovalDenied     = errors.New("hitl: approval denied by operator")
	ErrApprovalTimeout    = errors.New("hitl: approval timed out")
	ErrTicketNotFound     = errors.New("hitl: approval ticket not found")
	ErrTooManyPending     = errors.New("hitl: active approval capacity reached (fail-closed)")
	ErrGateClosed         = errors.New("hitl: approval gate is closed")
	ErrAuditFailed        = errors.New("hitl: approval audit persistence failed")
	ErrDecisionInProgress = errors.New("hitl: ticket decision already in progress")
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

type holdWaiter struct {
	id      uint64
	ctx     context.Context
	primary bool
}

// Ticket represents a single escalated action bound cryptographically to one
// exact canonical IntentHash.
type Ticket struct {
	ID                  string     `json:"id"`
	RequestID           string     `json:"request_id,omitempty"`
	AgentID             string     `json:"agent_id,omitempty"`
	Service             string     `json:"service"`
	Method              string     `json:"method"`
	Host                string     `json:"host"`
	Path                string     `json:"path"`
	IntentHash          string     `json:"intent_hash"`
	AmountMinor         *int64     `json:"amount_minor,omitempty"`
	AmountDisplay       string     `json:"amount_display,omitempty"`
	Payee               string     `json:"payee,omitempty"`
	Currency            string     `json:"currency,omitempty"`
	LedgerAmountMinor   *int64     `json:"ledger_amount_minor,omitempty"`
	LedgerCurrency      string     `json:"ledger_currency,omitempty"`
	FXRate              string     `json:"fx_rate,omitempty"`
	Reason              string     `json:"reason"`
	Status              Status     `json:"status"`
	DecisionNote        string     `json:"decision_note,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	DecidedAt           *time.Time `json:"decided_at,omitempty"`
	ApprovedAt          *time.Time `json:"approved_at,omitempty"`
	ConsumedAt          *time.Time `json:"consumed_at,omitempty"`
	ConsumedByRequestID string     `json:"consumed_by_request_id,omitempty"`
	Version             uint64     `json:"version,omitempty"`

	mode            string          // "hold" or "async"
	primaryCtx      context.Context // immutable primary requester context in hold mode (fixes S-P1-01)
	done            chan struct{}
	decideDone      chan struct{} // non-nil while deciding == true; closed when decision attempt finishes
	waiters         int
	holdWaiters     []holdWaiter
	nextWaiterID    uint64
	creating        bool
	deciding        bool
	cancelRequested bool
}

func (t *Ticket) snapshotLocked() Ticket {
	if t == nil {
		return Ticket{}
	}
	return cloneTicketSnapshot(*t)
}

func cloneTicketSnapshot(t Ticket) Ticket {
	t.AmountMinor = cloneInt64Ptr(t.AmountMinor)
	t.LedgerAmountMinor = cloneInt64Ptr(t.LedgerAmountMinor)
	t.DecidedAt = cloneTimePtr(t.DecidedAt)
	t.ApprovedAt = cloneTimePtr(t.ApprovedAt)
	t.ConsumedAt = cloneTimePtr(t.ConsumedAt)
	t.primaryCtx = nil
	t.done = nil
	t.decideDone = nil
	t.holdWaiters = nil
	return t
}

func (t *Ticket) addHoldWaiterLocked(ctx context.Context, primary bool) uint64 {
	t.nextWaiterID++
	id := t.nextWaiterID
	t.holdWaiters = append(t.holdWaiters, holdWaiter{id: id, ctx: ctx, primary: primary})
	t.waiters = len(t.holdWaiters)
	return id
}

func (t *Ticket) hasHoldWaiterLocked(id uint64) bool {
	if id == 0 {
		return false
	}
	for _, w := range t.holdWaiters {
		if w.id == id {
			return true
		}
	}
	return false
}

func (t *Ticket) removeHoldWaiterLocked(id uint64) {
	for i, w := range t.holdWaiters {
		if w.id == id {
			t.holdWaiters = append(t.holdWaiters[:i], t.holdWaiters[i+1:]...)
			break
		}
	}
	t.waiters = len(t.holdWaiters)
}

// isHoldCancelledLocked directly inspects live hold-mode waiter contexts under g.mu
// without waiting for a waiter goroutine to be scheduled (fixes S-P1-01).
// A hold ticket is non-deliverable if cancelRequested was set, the immutable primary
// requester context is cancelled, or no live (uncancelled) hold waiters remain.
func (t *Ticket) isHoldCancelledLocked() bool {
	if t.mode != "hold" {
		return false
	}
	if t.cancelRequested {
		return true
	}
	if t.primaryCtx != nil && t.primaryCtx.Err() != nil {
		return true
	}
	if len(t.holdWaiters) == 0 {
		return true
	}
	live := 0
	for _, w := range t.holdWaiters {
		if w.ctx != nil && w.ctx.Err() != nil {
			if w.primary {
				return true
			}
			continue
		}
		live++
	}
	return live == 0
}

func (t *Ticket) liveHoldWaitersExcludingLocked(excludeID uint64) int {
	live := 0
	for _, w := range t.holdWaiters {
		if w.id == excludeID {
			continue
		}
		if w.ctx == nil || w.ctx.Err() == nil {
			live++
		}
	}
	return live
}

func (t *Ticket) isTerminal() bool {
	switch t.Status {
	case StatusDenied, StatusConsumed, StatusExpired, StatusCancelled:
		return true
	default:
		return false
	}
}

func (t *Ticket) isActive() bool {
	return t.Status == StatusPending || t.Status == StatusApproved
}

// Notifier receives newly created pending approval tickets (CLI, Webhook, Telegram, Slack).
type Notifier interface {
	Notify(ctx context.Context, ticket Ticket) error
}

// NotifierFunc adapts a plain function into a Notifier.
type NotifierFunc func(ctx context.Context, ticket Ticket) error

func (f NotifierFunc) Notify(ctx context.Context, ticket Ticket) error {
	return f(ctx, ticket)
}

// MultiNotifier fans out a newly created approval ticket to multiple notifiers
// concurrently so one slow channel cannot delay delivery to other channels.
type MultiNotifier struct {
	Notifiers []Notifier
}

func (m *MultiNotifier) Notify(ctx context.Context, ticket Ticket) error {
	if m == nil || len(m.Notifiers) == 0 {
		return nil
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, n := range m.Notifiers {
		if n == nil {
			continue
		}
		wg.Add(1)
		go func(target Notifier, snap Ticket) {
			defer wg.Done()
			if err := target.Notify(ctx, snap); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}(n, cloneTicketSnapshot(ticket))
	}
	wg.Wait()
	return errors.Join(errs...)
}

// AuditSink durably records approval lifecycle events (APPROVAL_CREATED,
// APPROVAL_APPROVED, APPROVAL_DENIED, APPROVAL_EXPIRED, APPROVAL_CANCELLED).
// Returning a non-nil error prevents operator approval/denial from taking effect
// before its audit record is safely persisted.
type AuditSink func(eventType string, ticket Ticket) error

// DecisionListener observes ticket transitions out of StatusPending (used by
// Telegram/Slack bots to synchronize card updates across channels even when a
// ticket was decided via CLI, Web UI, or expiration).
type DecisionListener func(ticket Ticket)

// Request describes an escalated call entering the HITL gate.
type Request struct {
	RequestID         string
	AgentID           string
	Service           string
	Method            string
	Host              string
	Path              string
	IntentHash        string
	AmountMinor       *int64
	AmountDisplay     string
	Payee             string
	Currency          string
	LedgerAmountMinor *int64
	LedgerCurrency    string
	FXRate            string
	Reason            string
	ApprovalID        string        // optional X-WireFuse-Approval-ID header from agent
	Mode              string        // optional per-request runtime snapshot override ("hold" | "async")
	TTL               time.Duration // optional per-request runtime snapshot TTL override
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

type inflightTicketCreate struct {
	done     chan struct{}
	ticketID string
	err      error
}

// Gate manages per-intent single-use human approvals. Unlike session-wide
// domain/method approvals, every grant in Gate is cryptographically bound to
// exactly one IntentHash and atomically consumed by at most ONE caller.
type Gate struct {
	mu                sync.Mutex
	ttl               time.Duration
	mode              string // "hold" or "async"
	notifier          Notifier
	auditSink         AuditSink
	listeners         []DecisionListener
	now               func() time.Time
	maxPending        int
	maxActive         int
	maxTerminal       int
	terminalRetention time.Duration
	closed            bool

	byID           map[string]*Ticket
	byIntent       map[string][]*Ticket // intentHash -> tickets
	inflightCreate map[string]*inflightTicketCreate
	adminAuth      string

	notifyCh       chan Ticket
	notifyWG       sync.WaitGroup
	notifyStop     chan struct{}
	notifyCtx      context.Context
	notifyCancel   context.CancelFunc
	droppedNotif   atomic.Uint64
	onNotifyDrop   func(ticket Ticket, err error)
	closeOnce      sync.Once
	notifyEnqGrace time.Duration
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
		maxActive:         defaultMaxActiveTickets,
		maxTerminal:       defaultMaxTerminalTickets,
		terminalRetention: defaultTerminalRetention,
		notifyEnqGrace:    2 * time.Second,
		byID:              make(map[string]*Ticket),
		byIntent:          make(map[string][]*Ticket),
		inflightCreate:    make(map[string]*inflightTicketCreate),
	}
}

// EnableAsyncNotify starts a bounded background worker pool for outbound
// approval notifications so slow webhooks/bots never stall proxy responses.
// All WaitGroup counts are added under g.mu BEFORE unlocking so concurrent
// Gate.Close() never races with WaitGroup.Add (fixes F-P1-01).
func (g *Gate) EnableAsyncNotify(workers, queueSize int) {
	if workers <= 0 {
		workers = 2
	}
	if queueSize <= 0 {
		queueSize = 128
	}
	g.mu.Lock()
	if g.closed || g.notifyCh != nil {
		g.mu.Unlock()
		return
	}
	ch := make(chan Ticket, queueSize)
	stop := make(chan struct{})
	nCtx, nCancel := context.WithCancel(context.Background())
	g.notifyCh = ch
	g.notifyStop = stop
	g.notifyCtx = nCtx
	g.notifyCancel = nCancel
	g.notifyWG.Add(workers)
	g.mu.Unlock()

	for i := 0; i < workers; i++ {
		go g.notifyWorker(ch, stop, nCtx)
	}
}

func (g *Gate) notifyWorker(ch <-chan Ticket, stop <-chan struct{}, nCtx context.Context) {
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
				callCtx, cancel := context.WithTimeout(nCtx, 10*time.Second)
				_ = n.Notify(callCtx, tk)
				cancel()
			}
		case <-stop:
			return
		}
	}
}

// DroppedNotifications returns the count of outbound approval notifications
// that could not be enqueued within the bounded grace window.
func (g *Gate) DroppedNotifications() uint64 {
	return g.droppedNotif.Load()
}

// UpdateDefaults atomically updates default approval TTL and mode for newly
// created tickets (used during zero-downtime policy hot-reload). Already
// created in-flight tickets retain their original TTL and mode.
func (g *Gate) UpdateDefaults(ttl time.Duration, mode string) {
	if g == nil {
		return
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if mode != "async" {
		mode = "hold"
	}
	g.mu.Lock()
	g.ttl = ttl
	g.mode = mode
	g.mu.Unlock()
}

// Stats returns a pure in-memory snapshot of non-expired, published pending
// tickets, active tickets (pending + unconsumed approved), and dropped
// notifications for /metrics without triggering pruning I/O or audit events
// (fixes V020-P2-04).
func (g *Gate) Stats() (pending int, active int, dropped uint64) {
	if g == nil {
		return 0, 0, 0
	}
	now := g.now().UTC()
	g.mu.Lock()
	for _, t := range g.byID {
		if t.creating || !now.Before(t.ExpiresAt) {
			continue
		}
		if t.Status == StatusPending {
			pending++
			active++
		} else if t.Status == StatusApproved {
			active++
		}
	}
	g.mu.Unlock()
	return pending, active, g.droppedNotif.Load()
}

// SetNotifyDropHandler installs a callback invoked if a notification queue
// overflow occurs after waiting the bounded grace period.
func (g *Gate) SetNotifyDropHandler(fn func(ticket Ticket, err error)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onNotifyDrop = fn
}

// AddDecisionListener registers an observer invoked whenever a ticket leaves
// StatusPending (approve, deny, expire, cancel).
func (g *Gate) AddDecisionListener(fn DecisionListener) {
	if fn == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.listeners = append(g.listeners, fn)
}

// Close rejects new work, cancels all pending wait channels, and stops all
// background notification workers (cancelling any in-flight outbound notify
// requests). Safe for concurrent and repeated calls.
func (g *Gate) Close() {
	g.closeOnce.Do(func() {
		now := g.now().UTC()
		g.mu.Lock()
		g.closed = true
		var audits []auditEmission
		var decided []Ticket
		for _, t := range g.byID {
			if t.Status == StatusPending && !t.creating && !t.deciding {
				if g.transitionPendingLocked(t, StatusCancelled, "gate shutting down", now) {
					audits = append(audits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: t.snapshotLocked()})
					decided = append(decided, t.snapshotLocked())
				}
			}
		}
		stop := g.notifyStop
		cancel := g.notifyCancel
		g.notifyStop = nil
		g.notifyCh = nil
		g.notifyCancel = nil
		sink := g.auditSink
		listeners := append([]DecisionListener(nil), g.listeners...)
		g.mu.Unlock()

		emitAudits(sink, audits)
		notifyListeners(listeners, decided)
		if cancel != nil {
			cancel()
		}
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

// FormatAmountWithCurrency formats an approval amount together with its currency
// consistently across CLI, Telegram, Slack, and Web UI channels. Currency is
// bounded independently so an oversized currency string can never truncate or
// hide the actual numeric amount (fixes RC-P2-05).
func FormatAmountWithCurrency(amountDisplay, currency string) string {
	amountDisplay = strings.TrimSpace(amountDisplay)
	currency = strings.TrimSpace(currency)
	if amountDisplay == "" {
		return ""
	}
	amountDisplay = truncateUTF8(amountDisplay, maxDisplayAmountRunes)
	if currency != "" {
		currency = truncateUTF8(currency, maxDisplayCurrencyRunes)
		return currency + " " + amountDisplay
	}
	return amountDisplay
}

// consumeApprovedLocked is the SINGLE authoritative grant consumption path.
// Only the caller that successfully transitions StatusApproved -> StatusConsumed
// receives nil error and execution ownership (fixes F-P0-01).
// In hold mode, it also enforces primary-requester liveness and registered-waiter
// ownership atomically inside the consumption critical section, revoking any
// Approved hold grant whose primary requester has cancelled and emitting exactly
// one APPROVAL_CANCELLED audit and listener notification (fixes S-P1-01).
// If an Approved grant expired before consumption, it transitions to StatusExpired
// and returns the corresponding APPROVAL_EXPIRED audit and listener snapshot so
// callers emit them outside g.mu (fixes RC-P1-02).
func (g *Gate) consumeApprovedLocked(t *Ticket, reqID string, waiterID uint64, now time.Time) (error, *auditEmission, *Ticket) {
	if t == nil || t.creating {
		return ErrTicketNotFound, nil, nil
	}
	switch t.Status {
	case StatusApproved:
		if g.closed {
			if t.mode == "hold" {
				t.Status = StatusCancelled
				t.DecisionNote = "gate shutting down before grant consumption"
				ts := now
				t.DecidedAt = &ts
				t.Version++
				ae := auditEmission{eventType: "APPROVAL_CANCELLED", ticket: t.snapshotLocked()}
				dec := t.snapshotLocked()
				return ErrGateClosed, &ae, &dec
			}
			return ErrGateClosed, nil, nil
		}
		if !now.Before(t.ExpiresAt) {
			t.Status = StatusExpired
			ts := now
			t.DecidedAt = &ts
			t.Version++
			ae := auditEmission{eventType: "APPROVAL_EXPIRED", ticket: t.snapshotLocked()}
			dec := t.snapshotLocked()
			return ErrGrantExpired, &ae, &dec
		}
		if t.mode == "hold" {
			if t.isHoldCancelledLocked() {
				t.Status = StatusCancelled
				t.DecisionNote = "primary hold request cancelled before grant consumption"
				ts := now
				t.DecidedAt = &ts
				t.Version++
				ae := auditEmission{eventType: "APPROVAL_CANCELLED", ticket: t.snapshotLocked()}
				dec := t.snapshotLocked()
				if waiterID != 0 {
					return context.Canceled, &ae, &dec
				}
				return ErrGrantExpired, &ae, &dec
			}
			// Hold-mode grants belong strictly to their registered waiting hold callers;
			// an external caller arriving after approval (even with explicit ApprovalID)
			// cannot hijack an active hold grant.
			if waiterID == 0 || !t.hasHoldWaiterLocked(waiterID) {
				return ErrGrantExpired, nil, nil
			}
		}
		t.Status = StatusConsumed
		ts := now
		t.ConsumedAt = &ts
		t.ConsumedByRequestID = reqID
		t.Version++
		return nil, nil, nil
	case StatusConsumed:
		return ErrGrantConsumed, nil, nil
	case StatusDenied:
		return ErrApprovalDenied, nil, nil
	case StatusExpired, StatusCancelled:
		return ErrGrantExpired, nil, nil
	default:
		return ErrGrantExpired, nil, nil
	}
}

// Authorize checks for a valid unused single-use grant bound to req.IntentHash.
// If req.ApprovalID is supplied and belongs to a DIFFERENT IntentHash, Authorize
// fails closed with ErrIntentMismatch.
func (g *Gate) Authorize(ctx context.Context, req Request) Outcome {
	if ctx != nil && ctx.Err() != nil {
		return Outcome{Err: ctx.Err()}
	}
	for {
		now := g.now().UTC()
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return Outcome{Err: ErrGateClosed}
		}
		if ctx != nil && ctx.Err() != nil {
			g.mu.Unlock()
			return Outcome{Err: ctx.Err()}
		}
		expiredAudits, expiredTickets := g.pruneLocked(now)
		sink := g.auditSink
		listeners := append([]DecisionListener(nil), g.listeners...)

		// 1. If caller explicitly passed X-WireFuse-Approval-ID, strictly verify binding!
		if req.ApprovalID != "" {
			t, ok := g.byID[req.ApprovalID]
			if !ok || t.creating {
				g.mu.Unlock()
				emitAudits(sink, expiredAudits)
				notifyListeners(listeners, expiredTickets)
				return Outcome{Err: ErrTicketNotFound}
			}
			if t.IntentHash != req.IntentHash {
				cp := t.snapshotLocked()
				g.mu.Unlock()
				emitAudits(sink, expiredAudits)
				notifyListeners(listeners, expiredTickets)
				return Outcome{Ticket: cp, Err: fmt.Errorf("%w: ticket %s bound to %s, request has %s", ErrIntentMismatch, t.ID, shortHash(t.IntentHash), shortHash(req.IntentHash))}
			}
			if t.Status == StatusPending {
				if t.mode == "async" {
					cp := t.snapshotLocked()
					g.mu.Unlock()
					emitAudits(sink, expiredAudits)
					notifyListeners(listeners, expiredTickets)
					return Outcome{Pending: true, Ticket: cp}
				}
				waiterID := t.addHoldWaiterLocked(ctx, false)
				ch := t.done
				exp := t.ExpiresAt
				g.mu.Unlock()
				emitAudits(sink, expiredAudits)
				notifyListeners(listeners, expiredTickets)
				return g.waitForDecision(ctx, t.ID, req.RequestID, waiterID, false, ch, exp)
			}
			err, expA, expT := g.consumeApprovedLocked(t, req.RequestID, 0, now)
			if expA != nil {
				expiredAudits = append(expiredAudits, *expA)
			}
			if expT != nil {
				expiredTickets = append(expiredTickets, *expT)
			}
			cp := t.snapshotLocked()
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			notifyListeners(listeners, expiredTickets)
			if err != nil {
				return Outcome{Ticket: cp, Err: err}
			}
			return Outcome{Approved: true, Ticket: cp}
		}

		// 2. Check for an existing unused Approved grant matching exact IntentHash.
		// Hold-mode grants belong strictly to their in-flight hold waiters and are
		// NEVER silently inherited by unrelated anonymous retries (fixes S-P1-01).
		for _, t := range g.byIntent[req.IntentHash] {
			if t.creating || t.mode == "hold" {
				continue
			}
			if t.Status == StatusApproved {
				err, expA, expT := g.consumeApprovedLocked(t, req.RequestID, 0, now)
				if expA != nil {
					expiredAudits = append(expiredAudits, *expA)
				}
				if expT != nil {
					expiredTickets = append(expiredTickets, *expT)
				}
				if err == nil {
					cp := t.snapshotLocked()
					g.mu.Unlock()
					emitAudits(sink, expiredAudits)
					notifyListeners(listeners, expiredTickets)
					return Outcome{Approved: true, Ticket: cp}
				}
			}
		}

		// 3. Deduplicate concurrent in-flight creation for the exact same IntentHash
		// so parallel requests share ONE ticket and ONE APPROVAL_CREATED audit.
		// Once creation finishes, bind strictly to inflight.ticketID so waiters observe
		// that first ticket's exact outcome rather than minting a 2nd ticket if it was
		// immediately approved or denied (fixes RC-P2-01 & V-P2-01).
		if inflight, exists := g.inflightCreate[req.IntentHash]; exists {
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			notifyListeners(listeners, expiredTickets)
			select {
			case <-inflight.done:
				if inflight.err != nil {
					return Outcome{Err: inflight.err}
				}
				if inflight.ticketID != "" {
					req.ApprovalID = inflight.ticketID
				}
				continue
			case <-ctx.Done():
				return Outcome{Err: ctx.Err()}
			}
		}

		// 3b. Deduplicate an already-published Pending ticket for the exact IntentHash.
		for _, t := range g.byIntent[req.IntentHash] {
			if !t.creating && t.Status == StatusPending {
				if t.mode == "async" {
					cp := t.snapshotLocked()
					g.mu.Unlock()
					emitAudits(sink, expiredAudits)
					notifyListeners(listeners, expiredTickets)
					return Outcome{Pending: true, Ticket: cp}
				}
				waiterID := t.addHoldWaiterLocked(ctx, false)
				ch := t.done
				exp := t.ExpiresAt
				id := t.ID
				g.mu.Unlock()
				emitAudits(sink, expiredAudits)
				notifyListeners(listeners, expiredTickets)
				return g.waitForDecision(ctx, id, req.RequestID, waiterID, false, ch, exp)
			}
		}

		// Enforce both pending capacity and total active (pending + unconsumed approved) capacity.
		if g.pendingCountLocked() >= g.maxPending || g.activeCountLocked() >= g.effectiveMaxActiveLocked() {
			g.mu.Unlock()
			emitAudits(sink, expiredAudits)
			notifyListeners(listeners, expiredTickets)
			return Outcome{Err: ErrTooManyPending}
		}

		// 4. Reserve ticket slot with creating=true and inflightCreate entry so capacity
		// and deduplication are accounted for while hiding the ticket from operators
		// until APPROVAL_CREATED audit is durably persisted (fixes F-P1-02 & RC-P2-01).
		// Capture creation-time mode and TTL immutably on the Ticket (using request
		// snapshot overrides when supplied) so concurrent hot reloads never drift an
		// already-created ticket's mode or expiration (fixes V020-P1-02).
		createMode := g.mode
		if req.Mode == "hold" || req.Mode == "async" {
			createMode = req.Mode
		}
		createTTL := g.ttl
		if req.TTL > 0 {
			createTTL = req.TTL
		}
		ticket := &Ticket{
			ID:                newTicketID(),
			RequestID:         req.RequestID,
			AgentID:           req.AgentID,
			Service:           req.Service,
			Method:            req.Method,
			Host:              req.Host,
			Path:              req.Path,
			IntentHash:        req.IntentHash,
			AmountMinor:       cloneInt64Ptr(req.AmountMinor),
			AmountDisplay:     req.AmountDisplay,
			Payee:             req.Payee,
			Currency:          req.Currency,
			LedgerAmountMinor: cloneInt64Ptr(req.LedgerAmountMinor),
			LedgerCurrency:    req.LedgerCurrency,
			FXRate:            req.FXRate,
			Reason:            req.Reason,
			Status:            StatusPending,
			CreatedAt:         now,
			ExpiresAt:         now.Add(createTTL),
			Version:           1,
			mode:              createMode,
			done:              make(chan struct{}),
			creating:          true,
		}
		var primaryWaiterID uint64
		if createMode == "hold" {
			ticket.primaryCtx = ctx
			primaryWaiterID = ticket.addHoldWaiterLocked(ctx, true)
		}
		ic := &inflightTicketCreate{done: make(chan struct{})}
		g.inflightCreate[req.IntentHash] = ic
		g.byID[ticket.ID] = ticket
		g.byIntent[ticket.IntentHash] = append(g.byIntent[ticket.IntentHash], ticket)
		snapshot := ticket.snapshotLocked()
		g.mu.Unlock()

		emitAudits(sink, expiredAudits)
		notifyListeners(listeners, expiredTickets)

		// Persist APPROVAL_CREATED audit BEFORE publishing the ticket to operators!
		if sink != nil {
			if err := sink("APPROVAL_CREATED", snapshot); err != nil {
				wrapped := fmt.Errorf("%w: %v", ErrAuditFailed, err)
				g.mu.Lock()
				ticket.creating = false
				if primaryWaiterID != 0 {
					ticket.removeHoldWaiterLocked(primaryWaiterID)
				}
				g.removeTicketLocked(ticket)
				ic.err = wrapped
				if g.inflightCreate[req.IntentHash] == ic {
					delete(g.inflightCreate, req.IntentHash)
				}
				close(ic.done)
				g.mu.Unlock()
				return Outcome{Err: wrapped}
			}
		}

		// Publish ticket atomically (unless Gate closed or hold caller cancelled during creation audit).
		g.mu.Lock()
		ticket.creating = false
		if g.closed || (ticket.mode == "hold" && ctx != nil && ctx.Err() != nil) {
			if primaryWaiterID != 0 {
				ticket.removeHoldWaiterLocked(primaryWaiterID)
			}
			reason := "gate shutting down"
			retErr := ErrGateClosed
			if !g.closed && ctx != nil && ctx.Err() != nil {
				reason = "caller cancelled request during approval creation"
				retErr = ctx.Err()
			}
			g.transitionPendingLocked(ticket, StatusCancelled, reason, g.now().UTC())
			auditSnap := ticket.snapshotLocked()
			cp := ticket.snapshotLocked()
			ic.err = retErr
			if g.inflightCreate[req.IntentHash] == ic {
				delete(g.inflightCreate, req.IntentHash)
			}
			close(ic.done)
			g.mu.Unlock()
			if sink != nil {
				_ = sink("APPROVAL_CANCELLED", auditSnap)
			}
			return Outcome{Ticket: cp, Err: retErr}
		}
		ic.ticketID = ticket.ID
		if g.inflightCreate[req.IntentHash] == ic {
			delete(g.inflightCreate, req.IntentHash)
		}
		close(ic.done)

		snapshot = ticket.snapshotLocked()
		notifier := g.notifier
		notifyCh := g.notifyCh
		notifyStop := g.notifyStop
		mode := ticket.mode
		g.mu.Unlock()

		if notifier != nil {
			g.dispatchNotification(ctx, notifier, notifyCh, notifyStop, snapshot)
		}

		if mode == "async" {
			// Re-read current ticket state under lock. If approved during Notify,
			// ONLY THIS caller gets Approved=true if consumeApprovedLocked succeeds;
			// if another concurrent caller already consumed it, return ErrGrantConsumed!
			nowAfter := g.now().UTC()
			g.mu.Lock()
			moreExpired, moreExpTickets := g.pruneLocked(nowAfter)
			cur, ok := g.byID[ticket.ID]
			if !ok {
				g.mu.Unlock()
				emitAudits(sink, moreExpired)
				notifyListeners(listeners, moreExpTickets)
				return Outcome{Err: ErrGrantExpired}
			}
			if cur.Status == StatusPending {
				latest := cur.snapshotLocked()
				g.mu.Unlock()
				emitAudits(sink, moreExpired)
				notifyListeners(listeners, moreExpTickets)
				return Outcome{Pending: true, Ticket: latest}
			}
			consumeErr, expA, expT := g.consumeApprovedLocked(cur, req.RequestID, 0, nowAfter)
			if expA != nil {
				moreExpired = append(moreExpired, *expA)
			}
			if expT != nil {
				moreExpTickets = append(moreExpTickets, *expT)
			}
			latest := cur.snapshotLocked()
			g.mu.Unlock()
			emitAudits(sink, moreExpired)
			notifyListeners(listeners, moreExpTickets)
			if consumeErr != nil {
				return Outcome{Ticket: latest, Err: consumeErr}
			}
			return Outcome{Approved: true, Ticket: latest}
		}
		return g.waitForDecision(ctx, ticket.ID, req.RequestID, primaryWaiterID, true, ticket.done, ticket.ExpiresAt)
	}
}

func (g *Gate) dispatchNotification(ctx context.Context, notifier Notifier, notifyCh chan Ticket, notifyStop chan struct{}, snapshot Ticket) {
	if notifyCh == nil {
		_ = notifier.Notify(ctx, snapshot)
		return
	}
	select {
	case notifyCh <- snapshot:
		return
	default:
	}

	grace := g.notifyEnqGrace
	if grace <= 0 {
		grace = 2 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case notifyCh <- snapshot:
		return
	case <-notifyStop:
		g.recordDroppedNotification(snapshot, ErrGateClosed)
		return
	case <-ctx.Done():
		g.recordDroppedNotification(snapshot, ctx.Err())
		return
	case <-timer.C:
		g.recordDroppedNotification(snapshot, errors.New("hitl: async notification queue full"))
	}
}

func (g *Gate) recordDroppedNotification(tk Ticket, err error) {
	g.droppedNotif.Add(1)
	g.mu.Lock()
	cb := g.onNotifyDrop
	g.mu.Unlock()
	if cb != nil {
		cb(tk, err)
	}
}

func (g *Gate) waitForDecision(ctx context.Context, id, reqID string, waiterID uint64, isPrimary bool, done <-chan struct{}, expiresAt time.Time) Outcome {
	defer func() {
		g.mu.Lock()
		if t, ok := g.byID[id]; ok {
			t.removeHoldWaiterLocked(waiterID)
		}
		g.mu.Unlock()
	}()

	for {
		g.mu.Lock()
		t, ok := g.byID[id]
		if !ok {
			g.mu.Unlock()
			return Outcome{Err: ErrTicketNotFound}
		}
		if t.Status != StatusPending {
			// Ticket already left StatusPending; keep g.mu held for final consumption below.
			break
		}
		deciding := t.deciding
		decideDone := t.decideDone
		g.mu.Unlock()

		if deciding && decideDone != nil {
			// Operator decision audit is in flight: wait for decision attempt completion
			// (succeed OR rollback on audit failure) while continuing to honor ctx.Done()
			// so waiters NEVER block permanently (fixes RC-P1-02).
			select {
			case <-done:
			case <-decideDone:
			case <-ctx.Done():
				return g.handleWaiterCancel(ctx, id, waiterID, isPrimary)
			}
			continue
		}

		waitDur := expiresAt.Sub(g.now().UTC())
		if waitDur <= 0 {
			now := g.now().UTC()
			g.mu.Lock()
			var audits []auditEmission
			var decided []Ticket
			var cp Ticket
			stillDeciding := false
			if tk, ok := g.byID[id]; ok {
				if tk.deciding {
					stillDeciding = true
				} else if !now.Before(tk.ExpiresAt) && g.transitionPendingLocked(tk, StatusExpired, "approval timed out", now) {
					cp = tk.snapshotLocked()
					audits = append(audits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: tk.snapshotLocked()})
					decided = append(decided, tk.snapshotLocked())
				} else {
					cp = tk.snapshotLocked()
				}
			}
			sink := g.auditSink
			listeners := append([]DecisionListener(nil), g.listeners...)
			g.mu.Unlock()
			emitAudits(sink, audits)
			notifyListeners(listeners, decided)
			if stillDeciding {
				continue
			}
			if cp.Status == StatusExpired {
				return Outcome{Ticket: cp, Err: ErrApprovalTimeout}
			}
			continue
		}

		timer := time.NewTimer(waitDur)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return g.handleWaiterCancel(ctx, id, waiterID, isPrimary)
		}
	}

	// Note: break from loop leaves g.mu HELD.
	now := g.now().UTC()
	t, ok := g.byID[id]
	if !ok {
		g.mu.Unlock()
		return Outcome{Err: ErrTicketNotFound}
	}
	// Check Gate closure and caller context cancellation BEFORE consuming any
	// Approved hold grant, revoking the grant to StatusCancelled if no valid
	// hold waiter can consume it (closes Window 2 of S-P1-01).
	if g.closed {
		var revAudits []auditEmission
		var revTickets []Ticket
		if t.mode == "hold" && t.Status == StatusApproved {
			g.revokeApprovedHoldLocked(t, "gate shutting down before grant consumption", now, &revAudits, &revTickets)
		}
		cp := t.snapshotLocked()
		sink := g.auditSink
		listeners := append([]DecisionListener(nil), g.listeners...)
		g.mu.Unlock()
		emitAudits(sink, revAudits)
		notifyListeners(listeners, revTickets)
		return Outcome{Ticket: cp, Err: ErrGateClosed}
	}
	if ctx != nil && ctx.Err() != nil {
		var revAudits []auditEmission
		var revTickets []Ticket
		if t.mode == "hold" && t.Status == StatusApproved && (isPrimary || t.liveHoldWaitersExcludingLocked(waiterID) == 0) {
			g.revokeApprovedHoldLocked(t, "caller cancelled hold request before grant consumption", now, &revAudits, &revTickets)
		}
		cp := t.snapshotLocked()
		sink := g.auditSink
		listeners := append([]DecisionListener(nil), g.listeners...)
		g.mu.Unlock()
		emitAudits(sink, revAudits)
		notifyListeners(listeners, revTickets)
		return Outcome{Ticket: cp, Err: ctx.Err()}
	}
	if t.Status == StatusCancelled {
		cp := t.snapshotLocked()
		g.mu.Unlock()
		return Outcome{Ticket: cp, Err: context.Canceled}
	}
	if t.Status == StatusExpired {
		cp := t.snapshotLocked()
		g.mu.Unlock()
		return Outcome{Ticket: cp, Err: ErrApprovalTimeout}
	}
	err, expA, expT := g.consumeApprovedLocked(t, reqID, waiterID, now)
	cp := t.snapshotLocked()
	sink := g.auditSink
	listeners := append([]DecisionListener(nil), g.listeners...)
	g.mu.Unlock()
	if expA != nil {
		emitAudits(sink, []auditEmission{*expA})
	}
	if expT != nil {
		notifyListeners(listeners, []Ticket{*expT})
	}
	if err != nil {
		return Outcome{Ticket: cp, Err: err}
	}
	return Outcome{Approved: true, Ticket: cp}
}

func (g *Gate) revokeApprovedHoldLocked(t *Ticket, note string, now time.Time, audits *[]auditEmission, decided *[]Ticket) {
	if t == nil || t.Status != StatusApproved {
		return
	}
	t.Status = StatusCancelled
	t.DecisionNote = note
	ts := now
	t.DecidedAt = &ts
	t.Version++
	*audits = append(*audits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: t.snapshotLocked()})
	*decided = append(*decided, t.snapshotLocked())
}

func (g *Gate) handleWaiterCancel(ctx context.Context, id string, waiterID uint64, isPrimary bool) Outcome {
	now := g.now().UTC()
	g.mu.Lock()
	var audits []auditEmission
	var decided []Ticket
	var cp Ticket
	if tk, ok := g.byID[id]; ok {
		tk.removeHoldWaiterLocked(waiterID)
		shouldCancel := isPrimary || tk.isHoldCancelledLocked()
		if shouldCancel {
			switch tk.Status {
			case StatusPending:
				if tk.deciding {
					tk.cancelRequested = true
				} else if g.transitionPendingLocked(tk, StatusCancelled, "caller cancelled request", now) {
					audits = append(audits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: tk.snapshotLocked()})
					decided = append(decided, tk.snapshotLocked())
				}
			case StatusApproved:
				if tk.mode == "hold" {
					g.revokeApprovedHoldLocked(tk, "caller cancelled hold request before grant consumption", now, &audits, &decided)
				}
			}
		}
		cp = tk.snapshotLocked()
	}
	sink := g.auditSink
	listeners := append([]DecisionListener(nil), g.listeners...)
	g.mu.Unlock()
	emitAudits(sink, audits)
	notifyListeners(listeners, decided)
	return Outcome{Ticket: cp, Err: ctx.Err()}
}

// Approve durably audits the approval decision BEFORE waking any waiting
// hold-mode request or publishing the single-use grant.
func (g *Gate) Approve(id, note string) (Ticket, error) {
	return g.decide(id, StatusApproved, "APPROVAL_APPROVED", note)
}

// Deny durably audits the denial decision BEFORE waking any waiting hold-mode
// request.
func (g *Gate) Deny(id, note string) (Ticket, error) {
	return g.decide(id, StatusDenied, "APPROVAL_DENIED", note)
}

func (g *Gate) decide(id string, next Status, auditEvent, note string) (Ticket, error) {
	note = sanitizeNote(note)
	now := g.now().UTC()

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return Ticket{}, ErrGateClosed
	}
	expiredAudits, expiredTickets := g.pruneLocked(now)
	sink := g.auditSink
	listeners := append([]DecisionListener(nil), g.listeners...)

	t, ok := g.byID[id]
	if !ok || t.creating {
		g.mu.Unlock()
		emitAudits(sink, expiredAudits)
		notifyListeners(listeners, expiredTickets)
		return Ticket{}, ErrTicketNotFound
	}
	if t.Status != StatusPending {
		cp := t.snapshotLocked()
		g.mu.Unlock()
		emitAudits(sink, expiredAudits)
		notifyListeners(listeners, expiredTickets)
		return cp, fmt.Errorf("hitl: ticket %s is already %s", id, cp.Status)
	}
	if t.deciding {
		cp := t.snapshotLocked()
		g.mu.Unlock()
		emitAudits(sink, expiredAudits)
		notifyListeners(listeners, expiredTickets)
		return cp, fmt.Errorf("%w: ticket %s", ErrDecisionInProgress, id)
	}
	// Reserve single-ticket decision slot (preventing concurrent expiration or
	// duplicate decision while auditing outside g.mu).
	t.deciding = true
	decideDone := make(chan struct{})
	t.decideDone = decideDone
	candidate := t.snapshotLocked()
	candidate.Status = next
	if note != "" {
		candidate.DecisionNote = note
	}
	ts := now
	candidate.DecidedAt = &ts
	if next == StatusApproved {
		tsApp := now
		candidate.ApprovedAt = &tsApp
	}
	candidate.Version++
	g.mu.Unlock()

	emitAudits(sink, expiredAudits)
	notifyListeners(listeners, expiredTickets)

	// Persist operator decision audit BEFORE transitioning ticket & waking waiters!
	if sink != nil {
		if err := sink(auditEvent, candidate); err != nil {
			nowAfter := g.now().UTC()
			g.mu.Lock()
			t.deciding = false
			t.decideDone = nil
			close(decideDone)

			// Re-evaluate deferred gate-close, TTL expiration, or caller cancellation
			// immediately on audit rollback so no waiter ever hangs (fixes RC-P1-02).
			var postAudits []auditEmission
			var postDecided []Ticket
			if t.Status == StatusPending {
				switch {
				case g.closed:
					if g.transitionPendingLocked(t, StatusCancelled, "gate shutting down", nowAfter) {
						postAudits = append(postAudits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: t.snapshotLocked()})
						postDecided = append(postDecided, t.snapshotLocked())
					}
				case !nowAfter.Before(t.ExpiresAt):
					if g.transitionPendingLocked(t, StatusExpired, "approval timed out", nowAfter) {
						postAudits = append(postAudits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: t.snapshotLocked()})
						postDecided = append(postDecided, t.snapshotLocked())
					}
				case t.cancelRequested || t.isHoldCancelledLocked():
					if g.transitionPendingLocked(t, StatusCancelled, "caller cancelled request", nowAfter) {
						postAudits = append(postAudits, auditEmission{eventType: "APPROVAL_CANCELLED", ticket: t.snapshotLocked()})
						postDecided = append(postDecided, t.snapshotLocked())
					}
				}
			}
			postListeners := append([]DecisionListener(nil), g.listeners...)
			g.mu.Unlock()

			emitAudits(sink, postAudits)
			notifyListeners(postListeners, postDecided)
			return Ticket{}, fmt.Errorf("%w: %v", ErrAuditFailed, err)
		}
	}

	nowAfter := g.now().UTC()
	g.mu.Lock()
	t.deciding = false
	t.decideDone = nil
	close(decideDone)

	// Re-check Gate shutdown AND live hold-waiter context cancellation directly
	// under g.mu BEFORE publishing a consumable Approved grant — eliminating any
	// scheduling race between ctx cancellation and audit completion (fixes V-P1-04 & S-P1-01).
	holdCancelled := next == StatusApproved && (t.cancelRequested || t.isHoldCancelledLocked())
	if t.Status == StatusPending && (g.closed || holdCancelled) {
		reason := "gate shutting down after decision audit"
		retErr := ErrGateClosed
		if !g.closed && holdCancelled {
			reason = "caller cancelled request before approval published"
			retErr = context.Canceled
		}
		g.transitionPendingLocked(t, StatusCancelled, reason, nowAfter)
		auditSnap := t.snapshotLocked()
		listenerSnap := t.snapshotLocked()
		cp := t.snapshotLocked()
		postListeners := append([]DecisionListener(nil), g.listeners...)
		g.mu.Unlock()

		if sink != nil {
			_ = sink("APPROVAL_CANCELLED", auditSnap)
		}
		notifyListeners(postListeners, []Ticket{listenerSnap})
		return cp, retErr
	}

	if !g.transitionPendingLocked(t, next, note, now) {
		cp := t.snapshotLocked()
		g.mu.Unlock()
		return cp, fmt.Errorf("hitl: ticket %s is already %s", id, cp.Status)
	}
	listenerSnap := t.snapshotLocked()
	cp := t.snapshotLocked()
	listeners = append([]DecisionListener(nil), g.listeners...)
	g.mu.Unlock()

	notifyListeners(listeners, []Ticket{listenerSnap})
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
	if next == StatusApproved {
		t.ApprovedAt = &ts
	}
	t.Version++
	close(t.done)
	return true
}

// Peek returns a pure in-memory snapshot of a published ticket WITHOUT running
// pruneLocked or executing any synchronous AuditSink I/O. Used by latency-bounded
// admission handlers (e.g. Slack's 3-second HTTP ACK path, fixes V-P1-03).
func (g *Gate) Peek(id string) (Ticket, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.byID[id]
	if !ok || t.creating {
		return Ticket{}, false
	}
	return t.snapshotLocked(), true
}

// Get returns a snapshot of a ticket by ID with expiration evaluated.
func (g *Gate) Get(id string) (Ticket, bool) {
	g.mu.Lock()
	audits, expTickets := g.pruneLocked(g.now().UTC())
	sink := g.auditSink
	listeners := append([]DecisionListener(nil), g.listeners...)
	t, ok := g.byID[id]
	var cp Ticket
	if ok && !t.creating {
		cp = t.snapshotLocked()
	} else {
		ok = false
	}
	g.mu.Unlock()
	emitAudits(sink, audits)
	notifyListeners(listeners, expTickets)
	return cp, ok
}

// ListPending returns snapshots of all currently pending (published) tickets.
func (g *Gate) ListPending() []Ticket {
	g.mu.Lock()
	audits, expTickets := g.pruneLocked(g.now().UTC())
	sink := g.auditSink
	listeners := append([]DecisionListener(nil), g.listeners...)
	var out []Ticket
	for _, t := range g.byID {
		if !t.creating && t.Status == StatusPending {
			out = append(out, t.snapshotLocked())
		}
	}
	g.mu.Unlock()
	emitAudits(sink, audits)
	notifyListeners(listeners, expTickets)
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

func (g *Gate) activeCountLocked() int {
	n := 0
	for _, t := range g.byID {
		if t.isActive() {
			n++
		}
	}
	return n
}

func (g *Gate) effectiveMaxActiveLocked() int {
	eff := g.maxActive
	if eff <= 0 {
		eff = defaultMaxActiveTickets
	}
	if g.maxPending > 0 && g.maxPending < eff && g.maxActive == defaultMaxActiveTickets {
		eff = g.maxPending
	}
	return eff
}

func (g *Gate) pruneLocked(now time.Time) ([]auditEmission, []Ticket) {
	var audits []auditEmission
	var expired []Ticket
	var terminal []*Ticket

	for _, t := range g.byID {
		// Never expire or evict tickets actively being created or audited for decision (fixes F-P1-02).
		if t.creating || t.deciding {
			continue
		}
		if (t.Status == StatusPending || t.Status == StatusApproved) && !now.Before(t.ExpiresAt) {
			if t.Status == StatusPending {
				if g.transitionPendingLocked(t, StatusExpired, "approval expired", now) {
					audits = append(audits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: t.snapshotLocked()})
					expired = append(expired, t.snapshotLocked())
				}
			} else {
				t.Status = StatusExpired
				ts := now
				t.DecidedAt = &ts
				t.Version++
				audits = append(audits, auditEmission{eventType: "APPROVAL_EXPIRED", ticket: t.snapshotLocked()})
				expired = append(expired, t.snapshotLocked())
			}
		}
		if t.isTerminal() && t.waiters == 0 {
			terminal = append(terminal, t)
		}
	}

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

	if len(keptTerminal) > g.maxTerminal {
		sort.Slice(keptTerminal, func(i, j int) bool {
			return keptTerminal[i].CreatedAt.Before(keptTerminal[j].CreatedAt)
		})
		excess := len(keptTerminal) - g.maxTerminal
		for i := 0; i < excess; i++ {
			g.removeTicketLocked(keptTerminal[i])
		}
	}
	return audits, expired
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
		_ = sink(a.eventType, a.ticket)
	}
}

func notifyListeners(listeners []DecisionListener, tickets []Ticket) {
	if len(listeners) == 0 || len(tickets) == 0 {
		return
	}
	for _, tk := range tickets {
		for _, fn := range listeners {
			fn(cloneTicketSnapshot(tk))
		}
	}
}

// AdminHandler exposes a loopback HTTP API (and embedded zero-dependency Web
// Approval Console at /ui) for CLI / dashboard / bot operators to list pending
// approvals and approve or deny individual tickets.
func (g *Gate) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/ui") {
			serveApprovalUI(w, r)
			return
		}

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
				var extra any
				if err := dec.Decode(&extra); err != io.EOF {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "trailing data after JSON object"})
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
				status := http.StatusConflict
				if errors.Is(derr, ErrAuditFailed) || errors.Is(derr, ErrGateClosed) {
					status = http.StatusServiceUnavailable
				}
				w.WriteHeader(status)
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

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTimePtr(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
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
		if (r < 0x20 && r != '\t') || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func truncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func readBoundedHTTPBody(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds maximum limit of %d bytes", maxBytes)
	}
	return data, nil
}
