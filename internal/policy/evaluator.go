package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Decision is the deterministic verdict emitted by the policy engine.
type Decision string

const (
	DecisionAllow    Decision = "ALLOW"
	DecisionEscalate Decision = "ESCALATE"
	DecisionDeny     Decision = "DENY"
)

// EvalInput encapsulates all request attributes inspected by Engine.
type EvalInput struct {
	RequestID string
	AgentID   string
	Method    string
	Host      string
	Port      int
	UseTLS    bool
	Path      string
	RawPath   string
	RawQuery  string
	Body      []byte
}

// EvalResult holds the full decision, matched service, extracted intent, and
// any atomic daily-spend reservation handle.
type EvalResult struct {
	Decision            Decision
	ReasonCode          string
	Message             string
	Service             *ServiceRule
	AgentID             string
	LedgerKey           string
	LedgerAmountMinor   *int64
	LedgerCurrency      string
	FXRate              string
	Passthrough         bool
	StateError          bool
	Shadow              bool
	ShadowWouldDecision Decision
	ShadowWouldReason   string
	NormalizedPath      string
	Intent              *ExtractedIntent
	SpendReserveID      string
	DailySpendAfter     int64
}

type shadowSpendEntry struct {
	ts     int64
	amount int64
}

// shadowServiceWindow maintains bounded, per-service rolling velocity and
// 24h spend queues strictly sorted by timestamp. Sampling nowFn inside w.mu
// prevents goroutine-scheduling inversions under concurrency, and rare
// backward clock steps insert into sorted position so head pruning and running
// spend sums remain amortized O(1) permanently with zero post-rewind
// degradation (V020-P2-01-R).
type shadowServiceWindow struct {
	mu        sync.Mutex
	unit      string
	reqs      []int64
	reqHead   int
	spends    []shadowSpendEntry
	spendHead int
	spendSum  int64
}

func newShadowServiceWindow(unit string) *shadowServiceWindow {
	return &shadowServiceWindow{
		unit: unit,
	}
}

func compactInt64Queue(s []int64, head int) ([]int64, int) {
	active := len(s) - head
	if active == 0 {
		if cap(s) > 64 {
			return nil, 0
		}
		return s[:0], 0
	}
	if head >= 64 && head*2 >= len(s) || (cap(s) > 64 && active*4 < cap(s)) {
		out := make([]int64, active, max(active*2, 32))
		copy(out, s[head:])
		return out, 0
	}
	return s, head
}

func compactSpendQueue(s []shadowSpendEntry, head int) ([]shadowSpendEntry, int) {
	active := len(s) - head
	if active == 0 {
		if cap(s) > 64 {
			return nil, 0
		}
		return s[:0], 0
	}
	if head >= 64 && head*2 >= len(s) || (cap(s) > 64 && active*4 < cap(s)) {
		out := make([]shadowSpendEntry, active, max(active*2, 32))
		copy(out, s[head:])
		return out, 0
	}
	return s, head
}

func (w *shadowServiceWindow) checkAndRecordVelocity(maxPerMin int, nowFn func() time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	now := nowFn().UTC().UnixNano()
	// Because w.reqs[w.reqHead:] is strictly sorted by timestamp, expired
	// entries always form a contiguous prefix even after backward clock steps.
	for w.reqHead < len(w.reqs) && !isWithinRollingWindow(w.reqs[w.reqHead], now, velocityWindow) {
		w.reqHead++
	}
	if w.reqHead > 0 {
		w.reqs, w.reqHead = compactInt64Queue(w.reqs, w.reqHead)
	}

	activeLen := len(w.reqs) - w.reqHead
	if activeLen >= maxPerMin {
		// Mirror Enforce semantics: rejected requests do NOT consume rate capacity.
		return false
	}
	if activeLen == 0 || now >= w.reqs[len(w.reqs)-1] {
		w.reqs = append(w.reqs, now)
	} else {
		// Rare backward clock step: insert in sorted position so subsequent
		// calls remain O(1) with zero lasting performance degradation.
		idx := w.reqHead + sort.Search(activeLen, func(i int) bool {
			return w.reqs[w.reqHead+i] > now
		})
		w.reqs = append(w.reqs, 0)
		copy(w.reqs[idx+1:], w.reqs[idx:])
		w.reqs[idx] = now
	}
	return true
}

func (w *shadowServiceWindow) checkAndRecordSpend(amountMinor, dailyLimit int64, nowFn func() time.Time) (int64, bool, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	now := nowFn().UTC().UnixNano()
	// Because w.spends[w.spendHead:] is strictly sorted by timestamp, expired
	// entries always form a contiguous prefix even after backward clock steps.
	for w.spendHead < len(w.spends) && !isWithinRollingWindow(w.spends[w.spendHead].ts, now, dailySpendWindow) {
		w.spendSum -= w.spends[w.spendHead].amount
		w.spendHead++
	}
	if w.spendHead > 0 {
		if w.spendHead == len(w.spends) {
			w.spendSum = 0
		}
		w.spends, w.spendHead = compactSpendQueue(w.spends, w.spendHead)
	}

	nextTotal, allowed, overflow := evaluateSpendAddition(w.spendSum, amountMinor, dailyLimit)
	if overflow || !allowed {
		// Mirror Enforce semantics: rejected requests do NOT consume daily spend cap.
		return w.spendSum, false, overflow
	}
	if amountMinor == 0 {
		return w.spendSum, true, false
	}
	activeLen := len(w.spends) - w.spendHead
	entry := shadowSpendEntry{ts: now, amount: amountMinor}
	if activeLen == 0 || now >= w.spends[len(w.spends)-1].ts {
		w.spends = append(w.spends, entry)
	} else {
		// Rare backward clock step: insert in sorted position so subsequent
		// calls remain O(1) with zero lasting performance degradation.
		idx := w.spendHead + sort.Search(activeLen, func(i int) bool {
			return w.spends[w.spendHead+i].ts > now
		})
		w.spends = append(w.spends, shadowSpendEntry{})
		copy(w.spends[idx+1:], w.spends[idx:])
		w.spends[idx] = entry
	}
	w.spendSum = nextTotal
	return nextTotal, true, false
}

func (w *shadowServiceWindow) stats() (reqLen, reqCap, spendLen, spendCap int, spendSum int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.reqs) - w.reqHead, cap(w.reqs), len(w.spends) - w.spendHead, cap(w.spends), w.spendSum
}

// shadowServiceGroup shares a single mutex-guarded lazy window map across
// compatible hot reloads so first-time creation of composite (agent, currency)
// shadow buckets by an in-flight old-snapshot request stays unified with the
// newly loaded engine (fixes V030-P2-04).
type shadowServiceGroup struct {
	mu      sync.Mutex
	unit    string
	windows map[string]*shadowServiceWindow
}

func newShadowServiceGroup(unit string) *shadowServiceGroup {
	return &shadowServiceGroup{
		unit:    unit,
		windows: make(map[string]*shadowServiceWindow),
	}
}

func (g *shadowServiceGroup) windowFor(subKey string) *shadowServiceWindow {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.windows[subKey]
	if w == nil {
		w = newShadowServiceWindow(g.unit)
		g.windows[subKey] = w
	}
	return w
}

func (g *shadowServiceGroup) getExisting(subKey string) *shadowServiceWindow {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.windows[subKey]
}

// shadowTracker holds per-scope shared dry-run rolling window groups.
type shadowTracker struct {
	mu     sync.RWMutex
	groups map[string]*shadowServiceGroup // unitScope ("svc" or "svc|cur=XXX") -> shared group
}

func newShadowTracker(cfg *Config, prev *Engine) *shadowTracker {
	st := &shadowTracker{
		groups: make(map[string]*shadowServiceGroup),
	}
	if cfg == nil {
		return st
	}
	var prevByName map[string]*ServiceRule
	prevPerAgent := false
	if prev != nil && prev.cfg != nil && prev.shadow != nil {
		prevPerAgent = len(prev.cfg.Agents) > 0
		prevByName = make(map[string]*ServiceRule, len(prev.cfg.Services))
		for i := range prev.cfg.Services {
			s := &prev.cfg.Services[i]
			prevByName[s.Name] = s
		}
	}
	curPerAgent := len(cfg.Agents) > 0

	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if !svc.IsShadow() {
			continue
		}
		oldSvc := prevByName[svc.Name]
		sameAgentMode := prevByName != nil && oldSvc != nil && oldSvc.IsShadow() && prevPerAgent == curPerAgent

		// Always prepare the base service group (used for velocity and single-currency spend).
		baseUnit := ServiceAccountingUnit(svc)
		var baseGroup *shadowServiceGroup
		if sameAgentMode && (len(svc.Rules.CurrencyLimits) > 0) == (len(oldSvc.Rules.CurrencyLimits) > 0) && ServiceAccountingUnit(oldSvc) == baseUnit {
			baseGroup = prev.shadow.getExistingGroup(svc.Name)
		}
		if baseGroup == nil {
			baseGroup = newShadowServiceGroup(baseUnit)
		}
		st.groups[svc.Name] = baseGroup

		// For currency_limits services, prepare one shared group per currency scope
		// so compatible currencies carry over even if first created mid-reload.
		if len(svc.Rules.CurrencyLimits) > 0 {
			for cur := range svc.Rules.CurrencyLimits {
				scope := FormatLedgerKey(svc.Name, "", cur)
				curUnit := ServiceCurrencyAccountingUnit(svc, cur)
				var curGroup *shadowServiceGroup
				if sameAgentMode && len(oldSvc.Rules.CurrencyLimits) > 0 {
					if _, existed := oldSvc.Rules.CurrencyLimits[cur]; existed && ServiceCurrencyAccountingUnit(oldSvc, cur) == curUnit {
						curGroup = prev.shadow.getExistingGroup(scope)
					}
				}
				if curGroup == nil {
					curGroup = newShadowServiceGroup(curUnit)
				}
				st.groups[scope] = curGroup
			}
		}
	}
	return st
}

func (st *shadowTracker) getExistingGroup(scope string) *shadowServiceGroup {
	st.mu.RLock()
	g := st.groups[scope]
	st.mu.RUnlock()
	return g
}

func (st *shadowTracker) groupFor(scope string) *shadowServiceGroup {
	st.mu.RLock()
	g := st.groups[scope]
	st.mu.RUnlock()
	if g != nil {
		return g
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if g = st.groups[scope]; g == nil {
		g = newShadowServiceGroup("")
		st.groups[scope] = g
	}
	return g
}

func (st *shadowTracker) getExisting(ledgerKey string) *shadowServiceWindow {
	svc, agentID, cur := ParseLedgerKey(ledgerKey)
	scope := FormatLedgerKey(svc, "", cur)
	g := st.getExistingGroup(scope)
	if g == nil {
		return nil
	}
	return g.getExisting(agentID)
}

func (st *shadowTracker) windowFor(ledgerKey string) *shadowServiceWindow {
	svc, agentID, cur := ParseLedgerKey(ledgerKey)
	scope := FormatLedgerKey(svc, "", cur)
	return st.groupFor(scope).windowFor(agentID)
}

func (st *shadowTracker) checkAndRecordVelocity(ledgerKey string, maxPerMin int, nowFn func() time.Time) bool {
	return st.windowFor(ledgerKey).checkAndRecordVelocity(maxPerMin, nowFn)
}

func (st *shadowTracker) checkAndRecordSpend(ledgerKey string, amountMinor, dailyLimit int64, nowFn func() time.Time) (int64, bool, bool) {
	return st.windowFor(ledgerKey).checkAndRecordSpend(amountMinor, dailyLimit, nowFn)
}

// Engine evaluates incoming HTTP requests against a validated Config + StateStore.
type Engine struct {
	cfg    *Config
	state  StateBackend
	shadow *shadowTracker
	now    func() time.Time
}

// NewEngine constructs a policy Engine backed by state (typically *StateStore,
// or any custom StateBackend implementation).
func NewEngine(cfg *Config, state StateBackend) *Engine {
	return NewEngineWithCarryover(cfg, state, nil)
}

// NewEngineWithCarryover constructs a policy Engine for hot-reload, carrying
// over in-memory shadow windows for shadow services whose name and accounting
// unit remain compatible while dropping windows for removed or changed services.
func NewEngineWithCarryover(cfg *Config, state StateBackend, prev *Engine) *Engine {
	if isNilStateBackend(state) {
		state = nil
	}
	nowFn := time.Now
	if prev != nil && prev.now != nil {
		nowFn = prev.now
	}
	return &Engine{
		cfg:    cfg,
		state:  state,
		shadow: newShadowTracker(cfg, prev),
		now:    nowFn,
	}
}

// ShadowWindowStats returns internal window length, capacity, and running sum
// for a shadow service (primarily for diagnostics and tests).
func (e *Engine) ShadowWindowStats(service string) (reqLen, reqCap, spendLen, spendCap int, spendSum int64) {
	if e == nil || e.shadow == nil {
		return 0, 0, 0, 0, 0
	}
	w := e.shadow.getExisting(service)
	if w == nil {
		return 0, 0, 0, 0, 0
	}
	return w.stats()
}

// Config returns the underlying policy Config.
func (e *Engine) Config() *Config { return e.cfg }

// State returns the underlying rolling velocity/spend StateBackend.
func (e *Engine) State() StateBackend { return e.state }

// Evaluate is a convenience wrapper assuming HTTPS (UseTLS: true).
func (e *Engine) Evaluate(method, host string, port int, reqPath, rawQuery string, body []byte) *EvalResult {
	return e.EvaluateRequest(EvalInput{
		Method:   method,
		Host:     host,
		Port:     port,
		UseTLS:   true,
		Path:     reqPath,
		RawQuery: rawQuery,
		Body:     body,
	})
}

// EvaluateRequest matches the request (enforcing strict path normalization,
// scheme/port binding, and method-aware routing), parses payload semantics,
// computes canonical intent_hash, enforces fail-closed limits, and durably
// reserves daily spend if permitted.
func (e *Engine) EvaluateRequest(in EvalInput) *EvalResult {
	normPath, pathErr := ValidateAndNormalizePath(in.Path, in.RawPath)
	if pathErr != nil {
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "PATH_INVALID",
			Message:    pathErr.Error(),
		}
	}

	upperMethod := strings.ToUpper(strings.TrimSpace(in.Method))
	svc, methodMatched, enforceUnmatchedMethod, agentDenied := e.matchService(in.Host, in.Port, normPath, upperMethod, in.UseTLS, in.AgentID)
	if svc == nil {
		if e.cfg.Defaults.UnmatchedHost == "passthrough" {
			return &EvalResult{
				Decision:       DecisionAllow,
				ReasonCode:     "UNMATCHED_PASSTHROUGH",
				Message:        "host not matched; passthrough explicitly enabled",
				AgentID:        in.AgentID,
				Passthrough:    true,
				NormalizedPath: normPath,
			}
		}
		return &EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "EGRESS_DENIED",
			Message:        fmt.Sprintf("host %q (port %d, path %q) is not allowed by WireFuse egress policy", in.Host, in.Port, normPath),
			AgentID:        in.AgentID,
			NormalizedPath: normPath,
		}
	}

	if agentDenied {
		return &EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "AGENT_DENIED",
			Message:        fmt.Sprintf("agent %q is not authorized to access service %q (%s %s)", in.AgentID, svc.Name, upperMethod, normPath),
			Service:        svc,
			AgentID:        in.AgentID,
			NormalizedPath: normPath,
		}
	}

	// Refuse cleartext HTTP downgrade on protected services unless explicitly allowed.
	if !in.UseTLS && !svc.AllowInsecureHTTP && isSensitiveService(svc) {
		return &EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "INSECURE_SCHEME_DENIED",
			Message:        fmt.Sprintf("cleartext HTTP is forbidden for protected service %q (use HTTPS or set allow_insecure_http: true)", svc.Name),
			Service:        svc,
			AgentID:        in.AgentID,
			NormalizedPath: normPath,
		}
	}

	shadow := svc.IsShadow()
	finalize := func(res *EvalResult) *EvalResult {
		res.AgentID = in.AgentID
		if !shadow {
			return res
		}
		res.Shadow = true
		res.ShadowWouldDecision = res.Decision
		res.ShadowWouldReason = res.ReasonCode
		res.Decision = DecisionAllow
		res.ReasonCode = "POLICY_SHADOW_ALLOW"
		res.SpendReserveID = ""
		return res
	}

	// Enforce unified ledger health check across ALL sensitive/financial
	// services (even those without daily_limit or velocity rules, and even in
	// shadow mode) so a broken state store immediately halts traffic fail-closed.
	if isSensitiveService(svc) && e.state != nil {
		if err := e.state.CheckWritable(); err != nil {
			return &EvalResult{
				Decision:       DecisionDeny,
				ReasonCode:     "STATE_PERSISTENCE_ERROR",
				Message:        fmt.Sprintf("state store unavailable (fail-closed): %v", err),
				Service:        svc,
				AgentID:        in.AgentID,
				StateError:     true,
				NormalizedPath: normPath,
			}
		}
	}

	if !methodMatched {
		denyRes := &EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "METHOD_DENIED",
			Message:        fmt.Sprintf("HTTP method %s is not permitted for service %q", upperMethod, svc.Name),
			Service:        svc,
			AgentID:        in.AgentID,
			NormalizedPath: normPath,
		}
		// When equal-rank route candidates mix enforce and shadow services and
		// none declare this method, fail closed deterministically regardless of
		// YAML declaration order (fixes V020-P0-01).
		if enforceUnmatchedMethod {
			return denyRes
		}
		return finalize(denyRes)
	}

	velKey := FormatLedgerKey(svc.Name, in.AgentID, "")
	if svc.Rules.MaxRequestsPerMinute > 0 {
		var allowed bool
		if shadow {
			allowed = e.shadow.checkAndRecordVelocity(velKey, svc.Rules.MaxRequestsPerMinute, e.now)
		} else {
			if e.state == nil {
				return &EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     "STATE_PERSISTENCE_ERROR",
					Message:        fmt.Sprintf("velocity enforcement for service %q requires a non-nil StateBackend (fail-closed)", svc.Name),
					Service:        svc,
					AgentID:        in.AgentID,
					StateError:     true,
					NormalizedPath: normPath,
				}
			}
			var verr error
			allowed, verr = e.state.CheckAndRecordVelocity(velKey, svc.Rules.MaxRequestsPerMinute)
			if verr != nil {
				reason := "STATE_PERSISTENCE_ERROR"
				if errors.Is(verr, ErrIncompatibleLedgerUnit) {
					reason = "INCOMPATIBLE_LEDGER_UNIT"
				}
				return &EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     reason,
					Message:        fmt.Sprintf("velocity state persistence failed (fail-closed): %v", verr),
					Service:        svc,
					AgentID:        in.AgentID,
					StateError:     true,
					NormalizedPath: normPath,
				}
			}
		}
		if !allowed {
			return finalize(&EvalResult{
				Decision:       DecisionDeny,
				ReasonCode:     "VELOCITY_LIMIT_EXCEEDED",
				Message:        fmt.Sprintf("service %q exceeded max_requests_per_minute (%d)", svc.Name, svc.Rules.MaxRequestsPerMinute),
				Service:        svc,
				NormalizedPath: normPath,
			})
		}
	}

	intent, err := ExtractAndHashForAgent(in.AgentID, upperMethod, in.Host, normPath, in.RawQuery, in.Body, svc.Extract)
	if err != nil {
		reason := "PAYLOAD_INVALID"
		switch {
		case errors.Is(err, ErrGraphQLOperationDenied):
			reason = "GRAPHQL_OPERATION_DENIED"
		case errors.Is(err, ErrGraphQLBatchDenied):
			reason = "GRAPHQL_BATCH_MUTATION_DENIED"
		case errors.Is(err, ErrGraphQLInlineLiteralDenied):
			reason = "GRAPHQL_INLINE_LITERAL_DENIED"
		case errors.Is(err, ErrGraphQLVariableUnbound):
			reason = "GRAPHQL_VARIABLE_UNBOUND"
		}
		return finalize(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     reason,
			Message:        err.Error(),
			Service:        svc,
			NormalizedPath: normPath,
		})
	}

	rules := &svc.Rules
	requireAmount := rules.HasAmountRules()
	if svc.Extract != nil && svc.Extract.RequireAmount != nil {
		requireAmount = *svc.Extract.RequireAmount
	}
	if requireAmount && intent.AmountMinor == nil {
		return finalize(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "AMOUNT_MISSING",
			Message:        fmt.Sprintf("required amount field %q missing in payload for service %q", svc.Extract.Amount, svc.Name),
			Service:        svc,
			NormalizedPath: normPath,
			Intent:         intent,
		})
	}

	// 0. Multi-currency allowlist and per-currency / FX resolution (v0.3.0).
	if len(rules.AllowedCurrencies) > 0 {
		curAllowed := false
		for _, c := range rules.AllowedCurrencies {
			if intent.Currency != "" && intent.Currency == c {
				curAllowed = true
				break
			}
		}
		if !curAllowed {
			return finalize(&EvalResult{
				Decision:       DecisionDeny,
				ReasonCode:     "CURRENCY_DENIED",
				Message:        fmt.Sprintf("currency %q is not in allowed_currencies for service %q", intent.Currency, svc.Name),
				Service:        svc,
				NormalizedPath: normPath,
				Intent:         intent,
			})
		}
	}

	effAutoAllow := rules.AutoAllowMax
	effEscalate := rules.EscalateAbove
	effHardDeny := rules.HardDenyAbove
	effDailyLimit := rules.DailyLimit
	spendLedgerKey := FormatLedgerKey(svc.Name, in.AgentID, "")
	spendUnit := ServiceAccountingUnit(svc)
	var effAmountMinor *int64
	if intent.AmountMinor != nil {
		v := *intent.AmountMinor
		effAmountMinor = &v
	}
	ledgerCurrency := intent.Currency
	fxRateUsed := ""
	fxSuffix := ""

	if len(rules.CurrencyLimits) > 0 {
		cl, ok := rules.CurrencyLimits[intent.Currency]
		if !ok {
			return finalize(&EvalResult{
				Decision:       DecisionDeny,
				ReasonCode:     "CURRENCY_DENIED",
				Message:        fmt.Sprintf("currency %q has no configured entry in currency_limits for service %q", intent.Currency, svc.Name),
				Service:        svc,
				NormalizedPath: normPath,
				Intent:         intent,
			})
		}
		effAutoAllow = cl.AutoAllowMax
		effEscalate = cl.EscalateAbove
		effHardDeny = cl.HardDenyAbove
		effDailyLimit = cl.DailyLimit
		spendLedgerKey = FormatLedgerKey(svc.Name, in.AgentID, intent.Currency)
		spendUnit = ServiceCurrencyAccountingUnit(svc, intent.Currency)
		ledgerCurrency = intent.Currency
	} else if rules.BaseCurrency != "" {
		fx, ok := rules.FXRateFor(intent.Currency)
		if !ok {
			return finalize(&EvalResult{
				Decision:       DecisionDeny,
				ReasonCode:     "CURRENCY_DENIED",
				Message:        fmt.Sprintf("currency %q has no configured FX rate in fx_rates_to_base for service %q", intent.Currency, svc.Name),
				Service:        svc,
				NormalizedPath: normPath,
				Intent:         intent,
			})
		}
		ledgerCurrency = rules.BaseCurrency
		fxRateUsed = fx.Raw
		if effAmountMinor != nil {
			converted, cerr := fx.ConvertToBaseMinorCeil(*effAmountMinor)
			if cerr != nil {
				reason := "AMOUNT_OVERFLOW"
				if !errors.Is(cerr, ErrAmountOverflow) {
					reason = "PAYLOAD_INVALID"
				}
				return finalize(&EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     reason,
					Message:        fmt.Sprintf("FX conversion failed for %s -> %s: %v", intent.Currency, rules.BaseCurrency, cerr),
					Service:        svc,
					NormalizedPath: normPath,
					Intent:         intent,
				})
			}
			origMinor := *effAmountMinor
			effAmountMinor = &converted
			if intent.Currency != rules.BaseCurrency || converted != origMinor {
				scale, minorDigits := extractDisplaySpec(svc.Extract)
				fxSuffix = fmt.Sprintf(" (~%s %s at FX %s)", FormatAmountDisplay(converted, scale, minorDigits), rules.BaseCurrency, fx.Raw)
				// Bind the converted base-currency exposure & active FX rate into
				// IntentHash so a hot-reloaded FX rate change requires human
				// re-confirmation rather than silently reusing an approval
				// granted at a lower base-currency risk value (V030-P2-03).
				intent.IntentHash = bindFXToIntentHash(intent.IntentHash, intent.Currency, rules.BaseCurrency, fx.Raw, converted)
			}
		}
	}

	withLedgerMeta := func(res *EvalResult) *EvalResult {
		if res.LedgerKey == "" {
			res.LedgerKey = spendLedgerKey
		}
		if res.LedgerAmountMinor == nil && effAmountMinor != nil {
			v := *effAmountMinor
			res.LedgerAmountMinor = &v
		}
		if res.LedgerCurrency == "" && (fxRateUsed != "" || len(rules.CurrencyLimits) > 0) {
			res.LedgerCurrency = ledgerCurrency
		}
		if res.FXRate == "" && fxRateUsed != "" {
			res.FXRate = fxRateUsed
		}
		return res
	}
	attachLedgerMeta := func(res *EvalResult) *EvalResult {
		return finalize(withLedgerMeta(res))
	}

	// 1. Payee denylist (hard deny, overrides everything)
	if len(rules.PayeeDenylist) > 0 && intent.Payee != "" && matchesAnyGlob(intent.Payee, rules.PayeeDenylist) {
		return attachLedgerMeta(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "PAYEE_DENIED",
			Message:        fmt.Sprintf("payee %q matches denylist for service %q", intent.Payee, svc.Name),
			Service:        svc,
			NormalizedPath: normPath,
			Intent:         intent,
		})
	}

	// 2. Hard amount ceiling (cannot even be overridden by HITL)
	if effHardDeny != nil && effAmountMinor != nil && *effAmountMinor > *effHardDeny {
		scale, minorDigits := extractDisplaySpec(svc.Extract)
		return attachLedgerMeta(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "HARD_AMOUNT_LIMIT_EXCEEDED",
			Message:        fmt.Sprintf("amount %s%s exceeds hard_deny_above (%s) for service %q", intent.AmountDisplay, fxSuffix, FormatAmountDisplay(*effHardDeny, scale, minorDigits), svc.Name),
			Service:        svc,
			NormalizedPath: normPath,
			Intent:         intent,
		})
	}

	// 3. Payee allowlist hard-deny check before reserving daily spend
	payeeUnlisted := false
	if len(rules.PayeeAllowlist) > 0 {
		if intent.Payee == "" || !matchesAnyGlob(intent.Payee, rules.PayeeAllowlist) {
			if rules.UnlistedPayeeAction == "deny" {
				return attachLedgerMeta(&EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     "PAYEE_NOT_IN_ALLOWLIST",
					Message:        fmt.Sprintf("payee %q is not in allowlist for service %q", intent.Payee, svc.Name),
					Service:        svc,
					NormalizedPath: normPath,
					Intent:         intent,
				})
			}
			payeeUnlisted = true
		}
	}

	// 4. Rolling 24h daily spend limit (durable atomic reservation in enforce mode;
	// isolated in-memory rolling simulation in shadow mode so state.json is untouched).
	var reserveID string
	var dailyAfter int64
	if effDailyLimit != nil && effAmountMinor != nil {
		if shadow {
			var ok, overflow bool
			dailyAfter, ok, overflow = e.shadow.checkAndRecordSpend(spendLedgerKey, *effAmountMinor, *effDailyLimit, e.now)
			if overflow {
				return attachLedgerMeta(&EvalResult{
					Decision:          DecisionDeny,
					ReasonCode:        "AMOUNT_OVERFLOW",
					Message:           fmt.Sprintf("rolling 24h spend arithmetic overflow for service %q", svc.Name),
					Service:           svc,
					LedgerKey:         spendLedgerKey,
					LedgerAmountMinor: effAmountMinor,
					NormalizedPath:    normPath,
					Intent:            intent,
					DailySpendAfter:   dailyAfter,
				})
			}
			if !ok {
				scale, minorDigits := extractDisplaySpec(svc.Extract)
				return attachLedgerMeta(&EvalResult{
					Decision:          DecisionDeny,
					ReasonCode:        "DAILY_LIMIT_EXCEEDED",
					Message:           fmt.Sprintf("rolling 24h spend limit (%s) exceeded for service %q (current=%s, requested=%s%s)", FormatAmountDisplay(*effDailyLimit, scale, minorDigits), svc.Name, FormatAmountDisplay(dailyAfter, scale, minorDigits), intent.AmountDisplay, fxSuffix),
					Service:           svc,
					LedgerKey:         spendLedgerKey,
					LedgerAmountMinor: effAmountMinor,
					NormalizedPath:    normPath,
					Intent:            intent,
					DailySpendAfter:   dailyAfter,
				})
			}
		} else {
			if e.state == nil {
				return withLedgerMeta(&EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     "STATE_PERSISTENCE_ERROR",
					Message:        fmt.Sprintf("daily_limit enforcement for service %q requires a non-nil StateBackend (fail-closed)", svc.Name),
					Service:        svc,
					AgentID:        in.AgentID,
					LedgerKey:      spendLedgerKey,
					StateError:     true,
					NormalizedPath: normPath,
					Intent:         intent,
				})
			}
			var ok bool
			var serr error
			reserveID, dailyAfter, ok, serr = e.state.ReserveDailySpendWithUnit(spendLedgerKey, in.RequestID, spendUnit, *effAmountMinor, *effDailyLimit)
			if serr != nil {
				if errors.Is(serr, ErrAmountOverflow) {
					return withLedgerMeta(&EvalResult{
						Decision:          DecisionDeny,
						ReasonCode:        "AMOUNT_OVERFLOW",
						Message:           fmt.Sprintf("rolling 24h spend arithmetic overflow for service %q", svc.Name),
						Service:           svc,
						AgentID:           in.AgentID,
						LedgerKey:         spendLedgerKey,
						LedgerAmountMinor: effAmountMinor,
						NormalizedPath:    normPath,
						Intent:            intent,
						DailySpendAfter:   dailyAfter,
					})
				}
				reason := "STATE_PERSISTENCE_ERROR"
				if errors.Is(serr, ErrIncompatibleLedgerUnit) {
					reason = "INCOMPATIBLE_LEDGER_UNIT"
				}
				return withLedgerMeta(&EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     reason,
					Message:        fmt.Sprintf("daily spend reservation failed (fail-closed): %v", serr),
					Service:        svc,
					AgentID:        in.AgentID,
					LedgerKey:      spendLedgerKey,
					StateError:     true,
					NormalizedPath: normPath,
					Intent:         intent,
				})
			}
			if !ok {
				scale, minorDigits := extractDisplaySpec(svc.Extract)
				return withLedgerMeta(&EvalResult{
					Decision:          DecisionDeny,
					ReasonCode:        "DAILY_LIMIT_EXCEEDED",
					Message:           fmt.Sprintf("rolling 24h spend limit (%s) exceeded for service %q (current=%s, requested=%s%s)", FormatAmountDisplay(*effDailyLimit, scale, minorDigits), svc.Name, FormatAmountDisplay(dailyAfter, scale, minorDigits), intent.AmountDisplay, fxSuffix),
					Service:           svc,
					AgentID:           in.AgentID,
					LedgerKey:         spendLedgerKey,
					LedgerAmountMinor: effAmountMinor,
					NormalizedPath:    normPath,
					Intent:            intent,
				})
			}
			// Enforce StateBackend contract: positive-amount reservations MUST
			// return a trackable non-empty reservation ID so the pipeline can
			// durably mark DISPATCHING/COMMITTED/UNKNOWN or release on rejection
			// (fixes V040-P1-05).
			if *effAmountMinor > 0 && strings.TrimSpace(reserveID) == "" {
				return withLedgerMeta(&EvalResult{
					Decision:          DecisionDeny,
					ReasonCode:        "STATE_PERSISTENCE_ERROR",
					Message:           fmt.Sprintf("state backend returned empty reservation ID for positive spend %d on service %q (request_id=%s); upstream dispatch blocked for reconciliation", *effAmountMinor, svc.Name, in.RequestID),
					Service:           svc,
					AgentID:           in.AgentID,
					LedgerKey:         spendLedgerKey,
					LedgerAmountMinor: effAmountMinor,
					StateError:        true,
					NormalizedPath:    normPath,
					Intent:            intent,
				})
			}
		}
	}

	// 5. Escalation checks (single-use per-intent HITL required)
	if rules.AlwaysEscalate {
		return attachLedgerMeta(&EvalResult{
			Decision:          DecisionEscalate,
			ReasonCode:        "ALWAYS_ESCALATE",
			Message:           fmt.Sprintf("service %q requires human approval for every request", svc.Name),
			Service:           svc,
			LedgerKey:         spendLedgerKey,
			LedgerAmountMinor: effAmountMinor,
			NormalizedPath:    normPath,
			Intent:            intent,
			SpendReserveID:    reserveID,
			DailySpendAfter:   dailyAfter,
		})
	}

	escalateThreshold := effEscalate
	if escalateThreshold == nil {
		escalateThreshold = effAutoAllow
	}
	if escalateThreshold != nil && effAmountMinor != nil && *effAmountMinor > *escalateThreshold {
		scale, minorDigits := extractDisplaySpec(svc.Extract)
		reason := fmt.Sprintf("amount %s%s exceeds auto-allow threshold (%s)", intent.AmountDisplay, fxSuffix, FormatAmountDisplay(*escalateThreshold, scale, minorDigits))
		if payeeUnlisted {
			reason += fmt.Sprintf(" and payee %q is not in allowlist", intent.Payee)
		}
		return attachLedgerMeta(&EvalResult{
			Decision:          DecisionEscalate,
			ReasonCode:        "AMOUNT_REQUIRES_APPROVAL",
			Message:           reason,
			Service:           svc,
			LedgerKey:         spendLedgerKey,
			LedgerAmountMinor: effAmountMinor,
			NormalizedPath:    normPath,
			Intent:            intent,
			SpendReserveID:    reserveID,
			DailySpendAfter:   dailyAfter,
		})
	}

	if payeeUnlisted {
		return attachLedgerMeta(&EvalResult{
			Decision:          DecisionEscalate,
			ReasonCode:        "PAYEE_REQUIRES_APPROVAL",
			Message:           fmt.Sprintf("payee %q is not in allowlist for service %q", intent.Payee, svc.Name),
			Service:           svc,
			LedgerKey:         spendLedgerKey,
			LedgerAmountMinor: effAmountMinor,
			NormalizedPath:    normPath,
			Intent:            intent,
			SpendReserveID:    reserveID,
			DailySpendAfter:   dailyAfter,
		})
	}

	return attachLedgerMeta(&EvalResult{
		Decision:          DecisionAllow,
		ReasonCode:        "POLICY_AUTO_ALLOW",
		Message:           "request satisfied all policy guardrails",
		Service:           svc,
		LedgerKey:         spendLedgerKey,
		LedgerAmountMinor: effAmountMinor,
		NormalizedPath:    normPath,
		Intent:            intent,
		SpendReserveID:    reserveID,
		DailySpendAfter:   dailyAfter,
	})
}

func bindFXToIntentHash(baseIntentHash, origCur, baseCur, rateRaw string, convertedMinor int64) string {
	h := sha256.New()
	h.Write([]byte(baseIntentHash))
	h.Write([]byte{0})
	h.Write([]byte("fx"))
	h.Write([]byte{0})
	h.Write([]byte(origCur))
	h.Write([]byte{0})
	h.Write([]byte(baseCur))
	h.Write([]byte{0})
	h.Write([]byte(rateRaw))
	h.Write([]byte{0})
	h.Write([]byte(strconv.FormatInt(convertedMinor, 10)))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func isSensitiveService(svc *ServiceRule) bool {
	if svc == nil {
		return false
	}
	return svc.HasInject() ||
		svc.TLS != nil ||
		svc.Sign != nil ||
		svc.Rules.HasAmountRules() ||
		len(svc.Rules.PayeeAllowlist) > 0 ||
		len(svc.Rules.PayeeDenylist) > 0 ||
		svc.Rules.AlwaysEscalate
}

func extractDisplaySpec(ext *ExtractConfig) (int64, *int) {
	if ext == nil {
		return 1, nil
	}
	scale := ext.AmountScale
	if scale <= 0 {
		scale = 1
	}
	return scale, ext.MinorUnitDigits
}

func svcAllowsAgent(svc *ServiceRule, agentID string) bool {
	if svc == nil || len(svc.Agents) == 0 {
		return true
	}
	if agentID == "" {
		return false
	}
	for _, a := range svc.Agents {
		if a == agentID {
			return true
		}
	}
	return false
}

func (e *Engine) matchService(host string, port int, reqPath, upperMethod string, useTLS bool, agentID string) (svc *ServiceRule, methodMatched bool, enforceUnmatchedMethod bool, agentDenied bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if reqPath == "" {
		reqPath = "/"
	}
	var (
		bestExactHost bool
		bestPathLen   = -1
		candidates    []*ServiceRule
	)

	for i := range e.cfg.Services {
		cand := &e.cfg.Services[i]
		exact, ok := matchHost(host, cand.Host)
		if !ok {
			continue
		}
		if cand.Port != nil {
			if *cand.Port != port {
				continue
			}
		} else {
			// Default port locking prevents cross-port credential leakage when port is omitted.
			if useTLS && port != 443 {
				continue
			}
			if !useTLS && port != 80 {
				continue
			}
		}
		if !matchPathPrefix(reqPath, cand.PathPrefix) {
			continue
		}
		pathLen := len(cand.PathPrefix)
		if len(candidates) == 0 || (exact && !bestExactHost) || (exact == bestExactHost && pathLen > bestPathLen) {
			bestExactHost = exact
			bestPathLen = pathLen
			candidates = append(candidates[:0], cand)
		} else if exact == bestExactHost && pathLen == bestPathLen {
			candidates = append(candidates, cand)
		}
	}
	if len(candidates) == 0 {
		return nil, false, false, false
	}

	// Filter equal-rank candidates by agent principal authorization.
	// If the endpoint IS defined by WireFuse policy, but ONLY for other agents,
	// fail closed with AGENT_DENIED rather than falling back to passthrough.
	eligible := make([]*ServiceRule, 0, len(candidates))
	for _, c := range candidates {
		if svcAllowsAgent(c, agentID) {
			eligible = append(eligible, c)
		}
	}
	if len(eligible) == 0 {
		rep := candidates[0]
		for _, c := range candidates[1:] {
			if c.Name < rep.Name {
				rep = c
			}
		}
		return rep, false, false, true
	}

	// 1. Prefer the exact method-matching rule among eligible equal-rank candidates.
	for _, c := range eligible {
		if methodAllowed(upperMethod, c.Methods) {
			return c, true, false, false
		}
	}

	// 2. No eligible equal-rank candidate declared this method. Pick
	// deterministically (independent of YAML ordering): if ANY eligible
	// candidate is enforce, treat the undeclared method as strictly enforced
	// METHOD_DENIED.
	var repEnforce, repShadow *ServiceRule
	for _, c := range eligible {
		if !c.IsShadow() {
			if repEnforce == nil || c.Name < repEnforce.Name {
				repEnforce = c
			}
		} else {
			if repShadow == nil || c.Name < repShadow.Name {
				repShadow = c
			}
		}
	}
	if repEnforce != nil {
		return repEnforce, false, true, false
	}
	return repShadow, false, false, false
}

func matchHost(actual, pattern string) (exact bool, ok bool) {
	if actual == pattern {
		return true, true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(actual, suffix) && len(actual) > len(suffix) {
			return false, true
		}
	}
	return false, false
}

func matchPathPrefix(reqPath, prefix string) bool {
	if prefix == "/" {
		return true
	}
	if reqPath == prefix {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(reqPath, prefix)
	}
	return strings.HasPrefix(reqPath, prefix+"/")
}

func methodAllowed(method string, allowed []string) bool {
	for _, m := range allowed {
		if m == method || m == "*" {
			return true
		}
	}
	return false
}

func matchesAnyGlob(value string, patterns []string) bool {
	valLower := strings.ToLower(strings.TrimSpace(value))
	for _, pat := range patterns {
		patLower := strings.ToLower(strings.TrimSpace(pat))
		if ok, err := path.Match(patLower, valLower); err == nil && ok {
			return true
		}
	}
	return false
}
