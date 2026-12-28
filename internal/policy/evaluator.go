package policy

import (
	"fmt"
	"path"
	"strings"
)

// Decision is the deterministic verdict emitted by the policy engine.
type Decision string

const (
	DecisionAllow    Decision = "ALLOW"
	DecisionEscalate Decision = "ESCALATE"
	DecisionDeny     Decision = "DENY"
)

// EvalResult holds the full decision, matched service, extracted intent, and
// any atomic daily-spend reservation handle.
type EvalResult struct {
	Decision        Decision
	ReasonCode      string
	Message         string
	Service         *ServiceRule
	Passthrough     bool
	Intent          *ExtractedIntent
	SpendReserveID  string
	DailySpendAfter int64
}

// Engine evaluates incoming HTTP requests against a validated Config + StateStore.
type Engine struct {
	cfg   *Config
	state *StateStore
}

// NewEngine constructs a policy Engine.
func NewEngine(cfg *Config, state *StateStore) *Engine {
	return &Engine{cfg: cfg, state: state}
}

// Config returns the underlying policy Config.
func (e *Engine) Config() *Config { return e.cfg }

// State returns the underlying rolling velocity/spend StateStore.
func (e *Engine) State() *StateStore { return e.state }

// Evaluate matches the request, parses payload semantics, computes intent_hash,
// enforces fail-closed limits, and atomically reserves daily spend if permitted.
func (e *Engine) Evaluate(method, host string, port int, reqPath, rawQuery string, body []byte) *EvalResult {
	svc := e.matchService(host, port, reqPath)
	if svc == nil {
		if e.cfg.Defaults.UnmatchedHost == "passthrough" {
			return &EvalResult{
				Decision:    DecisionAllow,
				ReasonCode:  "UNMATCHED_PASSTHROUGH",
				Message:     "host not matched; passthrough explicitly enabled",
				Passthrough: true,
			}
		}
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "EGRESS_DENIED",
			Message:    fmt.Sprintf("host %q (port %d, path %q) is not allowed by WireFuse egress policy", host, port, reqPath),
		}
	}

	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if !methodAllowed(upperMethod, svc.Methods) {
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "METHOD_DENIED",
			Message:    fmt.Sprintf("HTTP method %s is not permitted for service %q", upperMethod, svc.Name),
			Service:    svc,
		}
	}

	if svc.Rules.MaxRequestsPerMinute > 0 && !e.state.CheckAndRecordVelocity(svc.Name, svc.Rules.MaxRequestsPerMinute) {
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "VELOCITY_LIMIT_EXCEEDED",
			Message:    fmt.Sprintf("service %q exceeded max_requests_per_minute (%d)", svc.Name, svc.Rules.MaxRequestsPerMinute),
			Service:    svc,
		}
	}

	intent, err := ExtractAndHash(upperMethod, host, reqPath, rawQuery, body, svc.Extract)
	if err != nil {
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "PAYLOAD_INVALID",
			Message:    err.Error(),
			Service:    svc,
		}
	}

	rules := &svc.Rules
	requireAmount := rules.HasAmountRules()
	if svc.Extract != nil && svc.Extract.RequireAmount != nil {
		requireAmount = *svc.Extract.RequireAmount
	}
	if requireAmount && intent.AmountMinor == nil {
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "AMOUNT_MISSING",
			Message:    fmt.Sprintf("required amount field %q missing in payload for service %q", svc.Extract.Amount, svc.Name),
			Service:    svc,
			Intent:     intent,
		}
	}

	// 1. Payee denylist (hard deny, overrides everything)
	if len(rules.PayeeDenylist) > 0 && intent.Payee != "" && matchesAnyGlob(intent.Payee, rules.PayeeDenylist) {
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "PAYEE_DENIED",
			Message:    fmt.Sprintf("payee %q matches denylist for service %q", intent.Payee, svc.Name),
			Service:    svc,
			Intent:     intent,
		}
	}

	// 2. Hard amount ceiling (cannot even be overridden by HITL)
	if rules.HardDenyAbove != nil && intent.AmountMinor != nil && *intent.AmountMinor > *rules.HardDenyAbove {
		scale := int64(1)
		if svc.Extract != nil {
			scale = svc.Extract.AmountScale
		}
		return &EvalResult{
			Decision:   DecisionDeny,
			ReasonCode: "HARD_AMOUNT_LIMIT_EXCEEDED",
			Message:    fmt.Sprintf("amount %s exceeds hard_deny_above (%s) for service %q", intent.AmountDisplay, FormatMinor(*rules.HardDenyAbove, scale), svc.Name),
			Service:    svc,
			Intent:     intent,
		}
	}

	// 3. Rolling 24h daily spend limit (atomic reservation against concurrent smurfing)
	var reserveID string
	var dailyAfter int64
	if rules.DailyLimit != nil && intent.AmountMinor != nil {
		var ok bool
		reserveID, dailyAfter, ok = e.state.ReserveDailySpend(svc.Name, *intent.AmountMinor, *rules.DailyLimit)
		if !ok {
			scale := int64(1)
			if svc.Extract != nil {
				scale = svc.Extract.AmountScale
			}
			return &EvalResult{
				Decision:   DecisionDeny,
				ReasonCode: "DAILY_LIMIT_EXCEEDED",
				Message:    fmt.Sprintf("rolling 24h spend limit (%s) exceeded for service %q (current=%s, requested=%s)", FormatMinor(*rules.DailyLimit, scale), svc.Name, FormatMinor(dailyAfter, scale), intent.AmountDisplay),
				Service:    svc,
				Intent:     intent,
			}
		}
	}

	// 4. Payee allowlist check
	payeeUnlisted := false
	if len(rules.PayeeAllowlist) > 0 {
		if intent.Payee == "" || !matchesAnyGlob(intent.Payee, rules.PayeeAllowlist) {
			if rules.UnlistedPayeeAction == "deny" {
				e.state.ReleaseSpend(svc.Name, reserveID)
				return &EvalResult{
					Decision:   DecisionDeny,
					ReasonCode: "PAYEE_NOT_IN_ALLOWLIST",
					Message:    fmt.Sprintf("payee %q is not in allowlist for service %q", intent.Payee, svc.Name),
					Service:    svc,
					Intent:     intent,
				}
			}
			payeeUnlisted = true
		}
	}

	// 5. Escalation checks (single-use per-intent HITL required)
	if rules.AlwaysEscalate {
		return &EvalResult{
			Decision:        DecisionEscalate,
			ReasonCode:      "ALWAYS_ESCALATE",
			Message:         fmt.Sprintf("service %q requires human approval for every request", svc.Name),
			Service:         svc,
			Intent:          intent,
			SpendReserveID:  reserveID,
			DailySpendAfter: dailyAfter,
		}
	}

	escalateThreshold := rules.EscalateAbove
	if escalateThreshold == nil {
		escalateThreshold = rules.AutoAllowMax
	}
	if escalateThreshold != nil && intent.AmountMinor != nil && *intent.AmountMinor > *escalateThreshold {
		scale := int64(1)
		if svc.Extract != nil {
			scale = svc.Extract.AmountScale
		}
		reason := fmt.Sprintf("amount %s exceeds auto-allow threshold (%s)", intent.AmountDisplay, FormatMinor(*escalateThreshold, scale))
		if payeeUnlisted {
			reason += fmt.Sprintf(" and payee %q is not in allowlist", intent.Payee)
		}
		return &EvalResult{
			Decision:        DecisionEscalate,
			ReasonCode:      "AMOUNT_REQUIRES_APPROVAL",
			Message:         reason,
			Service:         svc,
			Intent:          intent,
			SpendReserveID:  reserveID,
			DailySpendAfter: dailyAfter,
		}
	}

	if payeeUnlisted {
		return &EvalResult{
			Decision:        DecisionEscalate,
			ReasonCode:      "PAYEE_REQUIRES_APPROVAL",
			Message:         fmt.Sprintf("payee %q is not in allowlist for service %q", intent.Payee, svc.Name),
			Service:         svc,
			Intent:          intent,
			SpendReserveID:  reserveID,
			DailySpendAfter: dailyAfter,
		}
	}

	return &EvalResult{
		Decision:        DecisionAllow,
		ReasonCode:      "POLICY_AUTO_ALLOW",
		Message:         "request satisfied all policy guardrails",
		Service:         svc,
		Intent:          intent,
		SpendReserveID:  reserveID,
		DailySpendAfter: dailyAfter,
	}
}

func (e *Engine) matchService(host string, port int, reqPath string) *ServiceRule {
	host = strings.ToLower(strings.TrimSpace(host))
	if reqPath == "" {
		reqPath = "/"
	}
	var best *ServiceRule
	bestExactHost := false
	bestPathLen := -1

	for i := range e.cfg.Services {
		svc := &e.cfg.Services[i]
		exact, ok := matchHost(host, svc.Host)
		if !ok {
			continue
		}
		if svc.Port != nil && *svc.Port != port {
			continue
		}
		if !matchPathPrefix(reqPath, svc.PathPrefix) {
			continue
		}
		pathLen := len(svc.PathPrefix)
		if best == nil || (exact && !bestExactHost) || (exact == bestExactHost && pathLen > bestPathLen) {
			best = svc
			bestExactHost = exact
			bestPathLen = pathLen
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
