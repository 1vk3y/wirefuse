package policy

import (
	"fmt"
	"math"
	"path"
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

// shadowTracker tracks in-memory velocity and rolling 24h spend for services
// running in `enforcement: shadow` mode so dry-run evaluation accurately
// observes rate and anti-smurfing breaches without mutating state.json or
// polluting enforced spend caps.
type shadowTracker struct {
	mu     sync.Mutex
	reqs   map[string][]int64
	spends map[string][]shadowSpendEntry
}

func newShadowTracker() *shadowTracker {
	return &shadowTracker{
		reqs:   make(map[string][]int64),
		spends: make(map[string][]shadowSpendEntry),
	}
}

func (st *shadowTracker) checkAndRecordVelocity(service string, maxPerMin int, now int64) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	cutoff := now - int64(time.Minute)
	kept := st.reqs[service][:0]
	for _, ts := range st.reqs[service] {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	within := len(kept) < maxPerMin
	kept = append(kept, now)
	st.reqs[service] = kept
	return within
}

func (st *shadowTracker) checkAndRecordSpend(service string, amountMinor, dailyLimit, now int64) (int64, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	cutoff := now - int64(24*time.Hour)
	kept := st.spends[service][:0]
	var current int64
	for _, e := range st.spends[service] {
		if e.ts > cutoff {
			kept = append(kept, e)
			if e.amount > math.MaxInt64-current {
				current = math.MaxInt64
			} else {
				current += e.amount
			}
		}
	}
	var totalAfter int64
	overflow := amountMinor > math.MaxInt64-current
	if overflow {
		totalAfter = math.MaxInt64
	} else {
		totalAfter = current + amountMinor
	}
	within := !overflow && dailyLimit > 0 && totalAfter <= dailyLimit
	kept = append(kept, shadowSpendEntry{ts: now, amount: amountMinor})
	st.spends[service] = kept
	return totalAfter, within
}

// Engine evaluates incoming HTTP requests against a validated Config + StateStore.
type Engine struct {
	cfg    *Config
	state  *StateStore
	shadow *shadowTracker
}

// NewEngine constructs a policy Engine.
func NewEngine(cfg *Config, state *StateStore) *Engine {
	return &Engine{cfg: cfg, state: state, shadow: newShadowTracker()}
}

// Config returns the underlying policy Config.
func (e *Engine) Config() *Config { return e.cfg }

// State returns the underlying rolling velocity/spend StateStore.
func (e *Engine) State() *StateStore { return e.state }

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
	svc := e.matchService(in.Host, in.Port, normPath, upperMethod, in.UseTLS)
	if svc == nil {
		if e.cfg.Defaults.UnmatchedHost == "passthrough" {
			return &EvalResult{
				Decision:       DecisionAllow,
				ReasonCode:     "UNMATCHED_PASSTHROUGH",
				Message:        "host not matched; passthrough explicitly enabled",
				Passthrough:    true,
				NormalizedPath: normPath,
			}
		}
		return &EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "EGRESS_DENIED",
			Message:        fmt.Sprintf("host %q (port %d, path %q) is not allowed by WireFuse egress policy", in.Host, in.Port, normPath),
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
			NormalizedPath: normPath,
		}
	}

	shadow := svc.IsShadow()
	finalize := func(res *EvalResult) *EvalResult {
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
				StateError:     true,
				NormalizedPath: normPath,
			}
		}
	}

	if !methodAllowed(upperMethod, svc.Methods) {
		return finalize(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "METHOD_DENIED",
			Message:        fmt.Sprintf("HTTP method %s is not permitted for service %q", upperMethod, svc.Name),
			Service:        svc,
			NormalizedPath: normPath,
		})
	}

	if svc.Rules.MaxRequestsPerMinute > 0 {
		var allowed bool
		if shadow {
			allowed = e.shadow.checkAndRecordVelocity(svc.Name, svc.Rules.MaxRequestsPerMinute, time.Now().UTC().UnixNano())
		} else {
			var verr error
			allowed, verr = e.state.CheckAndRecordVelocity(svc.Name, svc.Rules.MaxRequestsPerMinute)
			if verr != nil {
				return &EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     "STATE_PERSISTENCE_ERROR",
					Message:        fmt.Sprintf("velocity state persistence failed (fail-closed): %v", verr),
					Service:        svc,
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

	intent, err := ExtractAndHash(upperMethod, in.Host, normPath, in.RawQuery, in.Body, svc.Extract)
	if err != nil {
		return finalize(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "PAYLOAD_INVALID",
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

	// 1. Payee denylist (hard deny, overrides everything)
	if len(rules.PayeeDenylist) > 0 && intent.Payee != "" && matchesAnyGlob(intent.Payee, rules.PayeeDenylist) {
		return finalize(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "PAYEE_DENIED",
			Message:        fmt.Sprintf("payee %q matches denylist for service %q", intent.Payee, svc.Name),
			Service:        svc,
			NormalizedPath: normPath,
			Intent:         intent,
		})
	}

	// 2. Hard amount ceiling (cannot even be overridden by HITL)
	if rules.HardDenyAbove != nil && intent.AmountMinor != nil && *intent.AmountMinor > *rules.HardDenyAbove {
		scale, minorDigits := extractDisplaySpec(svc.Extract)
		return finalize(&EvalResult{
			Decision:       DecisionDeny,
			ReasonCode:     "HARD_AMOUNT_LIMIT_EXCEEDED",
			Message:        fmt.Sprintf("amount %s exceeds hard_deny_above (%s) for service %q", intent.AmountDisplay, FormatAmountDisplay(*rules.HardDenyAbove, scale, minorDigits), svc.Name),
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
				return finalize(&EvalResult{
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
	if rules.DailyLimit != nil && intent.AmountMinor != nil {
		if shadow {
			var ok bool
			dailyAfter, ok = e.shadow.checkAndRecordSpend(svc.Name, *intent.AmountMinor, *rules.DailyLimit, time.Now().UTC().UnixNano())
			if !ok {
				scale, minorDigits := extractDisplaySpec(svc.Extract)
				return finalize(&EvalResult{
					Decision:        DecisionDeny,
					ReasonCode:      "DAILY_LIMIT_EXCEEDED",
					Message:         fmt.Sprintf("rolling 24h spend limit (%s) exceeded for service %q (shadow_after=%s, requested=%s)", FormatAmountDisplay(*rules.DailyLimit, scale, minorDigits), svc.Name, FormatAmountDisplay(dailyAfter, scale, minorDigits), intent.AmountDisplay),
					Service:         svc,
					NormalizedPath:  normPath,
					Intent:          intent,
					DailySpendAfter: dailyAfter,
				})
			}
		} else {
			var ok bool
			var serr error
			reserveID, dailyAfter, ok, serr = e.state.ReserveDailySpend(svc.Name, in.RequestID, *intent.AmountMinor, *rules.DailyLimit)
			if serr != nil {
				return &EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     "STATE_PERSISTENCE_ERROR",
					Message:        fmt.Sprintf("daily spend state persistence failed (fail-closed): %v", serr),
					Service:        svc,
					StateError:     true,
					NormalizedPath: normPath,
					Intent:         intent,
				}
			}
			if !ok {
				scale, minorDigits := extractDisplaySpec(svc.Extract)
				return &EvalResult{
					Decision:       DecisionDeny,
					ReasonCode:     "DAILY_LIMIT_EXCEEDED",
					Message:        fmt.Sprintf("rolling 24h spend limit (%s) exceeded for service %q (current=%s, requested=%s)", FormatAmountDisplay(*rules.DailyLimit, scale, minorDigits), svc.Name, FormatAmountDisplay(dailyAfter, scale, minorDigits), intent.AmountDisplay),
					Service:        svc,
					NormalizedPath: normPath,
					Intent:         intent,
				}
			}
		}
	}

	// 5. Escalation checks (single-use per-intent HITL required)
	if rules.AlwaysEscalate {
		return finalize(&EvalResult{
			Decision:        DecisionEscalate,
			ReasonCode:      "ALWAYS_ESCALATE",
			Message:         fmt.Sprintf("service %q requires human approval for every request", svc.Name),
			Service:         svc,
			NormalizedPath:  normPath,
			Intent:          intent,
			SpendReserveID:  reserveID,
			DailySpendAfter: dailyAfter,
		})
	}

	escalateThreshold := rules.EscalateAbove
	if escalateThreshold == nil {
		escalateThreshold = rules.AutoAllowMax
	}
	if escalateThreshold != nil && intent.AmountMinor != nil && *intent.AmountMinor > *escalateThreshold {
		scale, minorDigits := extractDisplaySpec(svc.Extract)
		reason := fmt.Sprintf("amount %s exceeds auto-allow threshold (%s)", intent.AmountDisplay, FormatAmountDisplay(*escalateThreshold, scale, minorDigits))
		if payeeUnlisted {
			reason += fmt.Sprintf(" and payee %q is not in allowlist", intent.Payee)
		}
		return finalize(&EvalResult{
			Decision:        DecisionEscalate,
			ReasonCode:      "AMOUNT_REQUIRES_APPROVAL",
			Message:         reason,
			Service:         svc,
			NormalizedPath:  normPath,
			Intent:          intent,
			SpendReserveID:  reserveID,
			DailySpendAfter: dailyAfter,
		})
	}

	if payeeUnlisted {
		return finalize(&EvalResult{
			Decision:        DecisionEscalate,
			ReasonCode:      "PAYEE_REQUIRES_APPROVAL",
			Message:         fmt.Sprintf("payee %q is not in allowlist for service %q", intent.Payee, svc.Name),
			Service:         svc,
			NormalizedPath:  normPath,
			Intent:          intent,
			SpendReserveID:  reserveID,
			DailySpendAfter: dailyAfter,
		})
	}

	return finalize(&EvalResult{
		Decision:        DecisionAllow,
		ReasonCode:      "POLICY_AUTO_ALLOW",
		Message:         "request satisfied all policy guardrails",
		Service:         svc,
		NormalizedPath:  normPath,
		Intent:          intent,
		SpendReserveID:  reserveID,
		DailySpendAfter: dailyAfter,
	})
}

func isSensitiveService(svc *ServiceRule) bool {
	if svc == nil {
		return false
	}
	return svc.HasInject() ||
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

func (e *Engine) matchService(host string, port int, reqPath, upperMethod string, useTLS bool) *ServiceRule {
	host = strings.ToLower(strings.TrimSpace(host))
	if reqPath == "" {
		reqPath = "/"
	}
	var best *ServiceRule
	bestExactHost := false
	bestPathLen := -1
	bestMethodMatch := false

	for i := range e.cfg.Services {
		svc := &e.cfg.Services[i]
		exact, ok := matchHost(host, svc.Host)
		if !ok {
			continue
		}
		if svc.Port != nil {
			if *svc.Port != port {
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
		if !matchPathPrefix(reqPath, svc.PathPrefix) {
			continue
		}
		pathLen := len(svc.PathPrefix)
		mMatch := methodAllowed(upperMethod, svc.Methods)

		better := false
		if best == nil {
			better = true
		} else if exact != bestExactHost {
			better = exact
		} else if pathLen != bestPathLen {
			better = pathLen > bestPathLen
		} else if mMatch && !bestMethodMatch {
			better = true
		}
		if better {
			best = svc
			bestExactHost = exact
			bestPathLen = pathLen
			bestMethodMatch = mMatch
		}
	}
	return best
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
