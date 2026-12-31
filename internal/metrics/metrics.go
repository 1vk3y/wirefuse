package metrics

import (
	"fmt"
	"io"
	"math"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxCounterSeries enforces a strict upper bound on total distinct series per
// counter map (reserving 1 guaranteed catch-all overflow slot so total map size
// never exceeds maxCounterSeries even under unbounded service/decision/reason
// combinations, with zero lost counts).
const maxCounterSeries = 4096

// approvalWaitBuckets defines Prometheus histogram upper bounds in seconds for
// HITL approval wait durations (covering instant async to full 5m hold waits).
var approvalWaitBuckets = []float64{0.1, 0.5, 1, 5, 15, 30, 60, 120, 300}

type reqKey struct {
	service  string
	decision string
	reason   string
}

type agentReqKey struct {
	agent    string
	service  string
	decision string
	reason   string
}

type shadowKey struct {
	service       string
	wouldDecision string
	wouldReason   string
}

// ServiceSpendSnapshot reports live rolling 24h spend and configured daily cap
// for a single policy service in minor currency units. When SpendMinorBig is
// non-nil it takes precedence over SpendMinor so cross-agent sums exceeding
// math.MaxInt64 never wrap around to negative values (fixes V030-P2-08).
type ServiceSpendSnapshot struct {
	Service       string
	SpendMinor    int64
	SpendMinorBig *big.Int
	LimitMinor    *int64
}

// AgentSpendSnapshot reports live rolling 24h spend for a multi-agent and/or
// per-currency composite ledger bucket.
type AgentSpendSnapshot struct {
	Agent      string
	Service    string
	Currency   string
	SpendMinor int64
}

// CurrencyLimitSnapshot reports a configured per-currency rolling 24h limit.
type CurrencyLimitSnapshot struct {
	Service    string
	Currency   string
	LimitMinor int64
}

// RuntimeSnapshot supplies live point-in-time gauges pulled during a /metrics
// scrape without introducing background polling goroutines.
type RuntimeSnapshot struct {
	ActiveTunnels     int
	ApprovalsPending  int
	ApprovalsActive   int
	NotificationsDrop uint64
	LedgerBroken      bool
	AuditBroken       bool
	AuditRecordsTotal uint64
	ServiceSpends     []ServiceSpendSnapshot
	AgentSpends       []AgentSpendSnapshot
	CurrencyLimits    []CurrencyLimitSnapshot
}

// Registry collects zero-dependency Prometheus metrics for WireFuse.
type Registry struct {
	version   string
	startedAt time.Time

	mu                sync.Mutex
	requests          map[reqKey]uint64
	agentRequests     map[agentReqKey]uint64
	proxyAuthFailures map[string]uint64
	shadowWould       map[shadowKey]uint64
	secretsRedacted   map[string]uint64
	approvalDecisions map[string]uint64
	policyReloads     map[string]uint64
	lastReloadUnix    float64

	waitBucketCounts []uint64
	waitCount        uint64
	waitSumSeconds   float64
}

// NewRegistry creates an initialized Prometheus metric registry.
func NewRegistry(version string) *Registry {
	now := time.Now().UTC()
	return &Registry{
		version:           version,
		startedAt:         now,
		requests:          make(map[reqKey]uint64),
		agentRequests:     make(map[agentReqKey]uint64),
		proxyAuthFailures: make(map[string]uint64),
		shadowWould:       make(map[shadowKey]uint64),
		secretsRedacted:   make(map[string]uint64),
		approvalDecisions: make(map[string]uint64),
		policyReloads:     make(map[string]uint64),
		lastReloadUnix:    float64(now.Unix()),
		waitBucketCounts:  make([]uint64, len(approvalWaitBuckets)),
	}
}

// IncRequest increments wirefuse_requests_total.
func (r *Registry) IncRequest(service, decision, reason string) {
	if r == nil {
		return
	}
	k := reqKey{
		service:  normalizeLabel(service, "_unmatched"),
		decision: strings.ToLower(normalizeLabel(decision, "unknown")),
		reason:   normalizeLabel(reason, "UNKNOWN"),
	}
	r.mu.Lock()
	if _, exists := r.requests[k]; !exists && len(r.requests) >= maxCounterSeries-1 {
		k = reqKey{service: "_overflow", decision: "overflow", reason: "CARDINALITY_CAP"}
	}
	r.requests[k]++
	r.mu.Unlock()
}

// IncAgentRequest increments wirefuse_agent_requests_total when multi-agent
// authentication assigns a non-empty agent principal.
func (r *Registry) IncAgentRequest(agent, service, decision, reason string) {
	if r == nil || strings.TrimSpace(agent) == "" {
		return
	}
	k := agentReqKey{
		agent:    normalizeLabel(agent, "_anonymous"),
		service:  normalizeLabel(service, "_unmatched"),
		decision: strings.ToLower(normalizeLabel(decision, "unknown")),
		reason:   normalizeLabel(reason, "UNKNOWN"),
	}
	r.mu.Lock()
	if _, exists := r.agentRequests[k]; !exists && len(r.agentRequests) >= maxCounterSeries-1 {
		k = agentReqKey{agent: "_overflow", service: "_overflow", decision: "overflow", reason: "CARDINALITY_CAP"}
	}
	r.agentRequests[k]++
	r.mu.Unlock()
}

// IncProxyAuthFailure increments wirefuse_proxy_auth_failures_total.
func (r *Registry) IncProxyAuthFailure(reason string) {
	if r == nil {
		return
	}
	key := normalizeLabel(reason, "PROXY_AUTH_FAILED")
	r.mu.Lock()
	if _, exists := r.proxyAuthFailures[key]; !exists && len(r.proxyAuthFailures) >= maxCounterSeries-1 {
		key = "_overflow"
	}
	r.proxyAuthFailures[key]++
	r.mu.Unlock()
}

// IncShadowWould increments wirefuse_shadow_would_total for shadow-mode dry-run observations.
func (r *Registry) IncShadowWould(service, wouldDecision, wouldReason string) {
	if r == nil {
		return
	}
	k := shadowKey{
		service:       normalizeLabel(service, "_unmatched"),
		wouldDecision: strings.ToLower(normalizeLabel(wouldDecision, "unknown")),
		wouldReason:   normalizeLabel(wouldReason, "UNKNOWN"),
	}
	r.mu.Lock()
	if _, exists := r.shadowWould[k]; !exists && len(r.shadowWould) >= maxCounterSeries-1 {
		k = shadowKey{service: "_overflow", wouldDecision: "overflow", wouldReason: "CARDINALITY_CAP"}
	}
	r.shadowWould[k]++
	r.mu.Unlock()
}

// IncSecretRedacted increments wirefuse_secrets_redacted_total.
func (r *Registry) IncSecretRedacted(service string) {
	if r == nil {
		return
	}
	svc := normalizeLabel(service, "_unmatched")
	r.mu.Lock()
	if _, exists := r.secretsRedacted[svc]; !exists && len(r.secretsRedacted) >= maxCounterSeries-1 {
		svc = "_overflow"
	}
	r.secretsRedacted[svc]++
	r.mu.Unlock()
}

// IncApprovalDecision increments wirefuse_approvals_decisions_total.
func (r *Registry) IncApprovalDecision(status string) {
	if r == nil {
		return
	}
	st := strings.ToLower(normalizeLabel(status, "unknown"))
	r.mu.Lock()
	r.approvalDecisions[st]++
	r.mu.Unlock()
}

// ObserveApprovalWait records one HITL authorization latency sample.
func (r *Registry) ObserveApprovalWait(d time.Duration) {
	if r == nil {
		return
	}
	secs := d.Seconds()
	if secs < 0 || math.IsNaN(secs) || math.IsInf(secs, 0) {
		secs = 0
	}
	r.mu.Lock()
	r.waitCount++
	r.waitSumSeconds += secs
	for i, bound := range approvalWaitBuckets {
		if secs <= bound {
			r.waitBucketCounts[i]++
		}
	}
	r.mu.Unlock()
}

// IncPolicyReload increments wirefuse_policy_reloads_total and updates the
// reload timestamp gauge on success.
func (r *Registry) IncPolicyReload(success bool) {
	if r == nil {
		return
	}
	res := "error"
	if success {
		res = "success"
	}
	r.mu.Lock()
	r.policyReloads[res]++
	if success {
		r.lastReloadUnix = float64(time.Now().UTC().Unix())
	}
	r.mu.Unlock()
}

// WritePrometheus writes all metrics in Prometheus Text Exposition Format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer, snap RuntimeSnapshot) {
	if r == nil {
		return
	}
	r.mu.Lock()
	reqs := make(map[reqKey]uint64, len(r.requests))
	for k, v := range r.requests {
		reqs[k] = v
	}
	agentReqs := make(map[agentReqKey]uint64, len(r.agentRequests))
	for k, v := range r.agentRequests {
		agentReqs[k] = v
	}
	authFails := make(map[string]uint64, len(r.proxyAuthFailures))
	for k, v := range r.proxyAuthFailures {
		authFails[k] = v
	}
	shadows := make(map[shadowKey]uint64, len(r.shadowWould))
	for k, v := range r.shadowWould {
		shadows[k] = v
	}
	redacted := make(map[string]uint64, len(r.secretsRedacted))
	for k, v := range r.secretsRedacted {
		redacted[k] = v
	}
	decisions := make(map[string]uint64, len(r.approvalDecisions))
	for k, v := range r.approvalDecisions {
		decisions[k] = v
	}
	reloads := make(map[string]uint64, len(r.policyReloads))
	for k, v := range r.policyReloads {
		reloads[k] = v
	}
	lastReload := r.lastReloadUnix
	waitBuckets := append([]uint64(nil), r.waitBucketCounts...)
	waitCount := r.waitCount
	waitSum := r.waitSumSeconds
	r.mu.Unlock()

	var b strings.Builder

	// Build info & uptime
	b.WriteString("# HELP wirefuse_info Static WireFuse build metadata.\n")
	b.WriteString("# TYPE wirefuse_info gauge\n")
	fmt.Fprintf(&b, "wirefuse_info{version=\"%s\"} 1\n", escapeLabel(r.version))

	b.WriteString("# HELP wirefuse_uptime_seconds Process uptime in seconds.\n")
	b.WriteString("# TYPE wirefuse_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "wirefuse_uptime_seconds %.3f\n", time.Since(r.startedAt).Seconds())

	// Fail-closed health gauges (primary P1 alerting signals)
	b.WriteString("# HELP wirefuse_ledger_broken 1 if the durable spend ledger entered fail-closed broken state, 0 otherwise.\n")
	b.WriteString("# TYPE wirefuse_ledger_broken gauge\n")
	fmt.Fprintf(&b, "wirefuse_ledger_broken %d\n", boolToInt(snap.LedgerBroken))

	b.WriteString("# HELP wirefuse_audit_broken 1 if the SHA-256 audit chain entered fail-closed broken/closed state, 0 otherwise.\n")
	b.WriteString("# TYPE wirefuse_audit_broken gauge\n")
	fmt.Fprintf(&b, "wirefuse_audit_broken %d\n", boolToInt(snap.AuditBroken))

	b.WriteString("# HELP wirefuse_audit_records_total Current sequence count of the SHA-256 audit chain.\n")
	b.WriteString("# TYPE wirefuse_audit_records_total gauge\n")
	fmt.Fprintf(&b, "wirefuse_audit_records_total %d\n", snap.AuditRecordsTotal)

	b.WriteString("# HELP wirefuse_active_tunnels Number of active intercepted HTTPS CONNECT tunnels.\n")
	b.WriteString("# TYPE wirefuse_active_tunnels gauge\n")
	fmt.Fprintf(&b, "wirefuse_active_tunnels %d\n", snap.ActiveTunnels)

	// Requests counter
	b.WriteString("# HELP wirefuse_requests_total Total proxied HTTP requests by service, decision, and reason.\n")
	b.WriteString("# TYPE wirefuse_requests_total counter\n")
	reqKeys := make([]reqKey, 0, len(reqs))
	for k := range reqs {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool {
		if reqKeys[i].service != reqKeys[j].service {
			return reqKeys[i].service < reqKeys[j].service
		}
		if reqKeys[i].decision != reqKeys[j].decision {
			return reqKeys[i].decision < reqKeys[j].decision
		}
		return reqKeys[i].reason < reqKeys[j].reason
	})
	for _, k := range reqKeys {
		fmt.Fprintf(&b, "wirefuse_requests_total{service=\"%s\",decision=\"%s\",reason=\"%s\"} %d\n",
			escapeLabel(k.service), escapeLabel(k.decision), escapeLabel(k.reason), reqs[k])
	}

	if len(agentReqs) > 0 {
		b.WriteString("# HELP wirefuse_agent_requests_total Total proxied HTTP requests attributed by authenticated agent principal.\n")
		b.WriteString("# TYPE wirefuse_agent_requests_total counter\n")
		aKeys := make([]agentReqKey, 0, len(agentReqs))
		for k := range agentReqs {
			aKeys = append(aKeys, k)
		}
		sort.Slice(aKeys, func(i, j int) bool {
			if aKeys[i].agent != aKeys[j].agent {
				return aKeys[i].agent < aKeys[j].agent
			}
			if aKeys[i].service != aKeys[j].service {
				return aKeys[i].service < aKeys[j].service
			}
			if aKeys[i].decision != aKeys[j].decision {
				return aKeys[i].decision < aKeys[j].decision
			}
			return aKeys[i].reason < aKeys[j].reason
		})
		for _, k := range aKeys {
			fmt.Fprintf(&b, "wirefuse_agent_requests_total{agent=\"%s\",service=\"%s\",decision=\"%s\",reason=\"%s\"} %d\n",
				escapeLabel(k.agent), escapeLabel(k.service), escapeLabel(k.decision), escapeLabel(k.reason), agentReqs[k])
		}
	}

	if len(authFails) > 0 {
		b.WriteString("# HELP wirefuse_proxy_auth_failures_total Total failed Proxy-Authorization authentication attempts.\n")
		b.WriteString("# TYPE wirefuse_proxy_auth_failures_total counter\n")
		fKeys := make([]string, 0, len(authFails))
		for k := range authFails {
			fKeys = append(fKeys, k)
		}
		sort.Strings(fKeys)
		for _, k := range fKeys {
			fmt.Fprintf(&b, "wirefuse_proxy_auth_failures_total{reason=\"%s\"} %d\n", escapeLabel(k), authFails[k])
		}
	}

	// Shadow mode dry-run counter
	b.WriteString("# HELP wirefuse_shadow_would_total Total shadow-mode requests categorized by what enforce mode would have decided.\n")
	b.WriteString("# TYPE wirefuse_shadow_would_total counter\n")
	shKeys := make([]shadowKey, 0, len(shadows))
	for k := range shadows {
		shKeys = append(shKeys, k)
	}
	sort.Slice(shKeys, func(i, j int) bool {
		if shKeys[i].service != shKeys[j].service {
			return shKeys[i].service < shKeys[j].service
		}
		if shKeys[i].wouldDecision != shKeys[j].wouldDecision {
			return shKeys[i].wouldDecision < shKeys[j].wouldDecision
		}
		return shKeys[i].wouldReason < shKeys[j].wouldReason
	})
	for _, k := range shKeys {
		fmt.Fprintf(&b, "wirefuse_shadow_would_total{service=\"%s\",would_decision=\"%s\",would_reason=\"%s\"} %d\n",
			escapeLabel(k.service), escapeLabel(k.wouldDecision), escapeLabel(k.wouldReason), shadows[k])
	}

	// Secret redaction catches
	b.WriteString("# HELP wirefuse_secrets_redacted_total Total upstream responses where echoed secret material was redacted.\n")
	b.WriteString("# TYPE wirefuse_secrets_redacted_total counter\n")
	redSvcs := make([]string, 0, len(redacted))
	for k := range redacted {
		redSvcs = append(redSvcs, k)
	}
	sort.Strings(redSvcs)
	for _, svc := range redSvcs {
		fmt.Fprintf(&b, "wirefuse_secrets_redacted_total{service=\"%s\"} %d\n", escapeLabel(svc), redacted[svc])
	}

	// HITL gauges & counters
	b.WriteString("# HELP wirefuse_approvals_pending Current number of pending per-intent HITL approval tickets.\n")
	b.WriteString("# TYPE wirefuse_approvals_pending gauge\n")
	fmt.Fprintf(&b, "wirefuse_approvals_pending %d\n", snap.ApprovalsPending)

	b.WriteString("# HELP wirefuse_approvals_active Current number of active (pending + unconsumed approved) HITL tickets.\n")
	b.WriteString("# TYPE wirefuse_approvals_active gauge\n")
	fmt.Fprintf(&b, "wirefuse_approvals_active %d\n", snap.ApprovalsActive)

	b.WriteString("# HELP wirefuse_approval_notifications_dropped_total Total approval notifications dropped due to queue saturation.\n")
	b.WriteString("# TYPE wirefuse_approval_notifications_dropped_total counter\n")
	fmt.Fprintf(&b, "wirefuse_approval_notifications_dropped_total %d\n", snap.NotificationsDrop)

	b.WriteString("# HELP wirefuse_approvals_decisions_total Total HITL ticket transitions by terminal/decision status.\n")
	b.WriteString("# TYPE wirefuse_approvals_decisions_total counter\n")
	decStatuses := make([]string, 0, len(decisions))
	for k := range decisions {
		decStatuses = append(decStatuses, k)
	}
	sort.Strings(decStatuses)
	for _, st := range decStatuses {
		fmt.Fprintf(&b, "wirefuse_approvals_decisions_total{status=\"%s\"} %d\n", escapeLabel(st), decisions[st])
	}

	// HITL wait duration histogram
	b.WriteString("# HELP wirefuse_approval_wait_seconds Duration spent waiting in HITL authorization in seconds.\n")
	b.WriteString("# TYPE wirefuse_approval_wait_seconds histogram\n")
	for i, bound := range approvalWaitBuckets {
		fmt.Fprintf(&b, "wirefuse_approval_wait_seconds_bucket{le=\"%g\"} %d\n", bound, waitBuckets[i])
	}
	fmt.Fprintf(&b, "wirefuse_approval_wait_seconds_bucket{le=\"+Inf\"} %d\n", waitCount)
	fmt.Fprintf(&b, "wirefuse_approval_wait_seconds_sum %.6f\n", waitSum)
	fmt.Fprintf(&b, "wirefuse_approval_wait_seconds_count %d\n", waitCount)

	// Rolling 24h spend & daily limit per configured service
	spends := append([]ServiceSpendSnapshot(nil), snap.ServiceSpends...)
	sort.Slice(spends, func(i, j int) bool { return spends[i].Service < spends[j].Service })

	b.WriteString("# HELP wirefuse_daily_spend_minor Current rolling 24h spend per service in minor currency units.\n")
	b.WriteString("# TYPE wirefuse_daily_spend_minor gauge\n")
	for _, s := range spends {
		if s.SpendMinorBig != nil {
			fmt.Fprintf(&b, "wirefuse_daily_spend_minor{service=\"%s\"} %s\n", escapeLabel(s.Service), s.SpendMinorBig.String())
		} else {
			fmt.Fprintf(&b, "wirefuse_daily_spend_minor{service=\"%s\"} %d\n", escapeLabel(s.Service), s.SpendMinor)
		}
	}

	b.WriteString("# HELP wirefuse_daily_limit_minor Configured rolling 24h spend limit per service (or per-agent bucket in multi-agent mode) in minor currency units.\n")
	b.WriteString("# TYPE wirefuse_daily_limit_minor gauge\n")
	for _, s := range spends {
		if s.LimitMinor != nil {
			fmt.Fprintf(&b, "wirefuse_daily_limit_minor{service=\"%s\"} %d\n", escapeLabel(s.Service), *s.LimitMinor)
		}
	}

	if len(snap.CurrencyLimits) > 0 {
		curLims := append([]CurrencyLimitSnapshot(nil), snap.CurrencyLimits...)
		sort.Slice(curLims, func(i, j int) bool {
			if curLims[i].Service != curLims[j].Service {
				return curLims[i].Service < curLims[j].Service
			}
			return curLims[i].Currency < curLims[j].Currency
		})
		b.WriteString("# HELP wirefuse_currency_daily_limit_minor Configured rolling 24h per-currency spend limit in minor units.\n")
		b.WriteString("# TYPE wirefuse_currency_daily_limit_minor gauge\n")
		for _, cl := range curLims {
			fmt.Fprintf(&b, "wirefuse_currency_daily_limit_minor{service=\"%s\",currency=\"%s\"} %d\n",
				escapeLabel(cl.Service), escapeLabel(cl.Currency), cl.LimitMinor)
		}
	}

	if len(snap.AgentSpends) > 0 {
		// Normalize, deduplicate, and sort deterministically using raw empty
		// string ("") for anonymous agent or default currency so no valid agent
		// ID (such as "_default") can ever collide with an anonymous bucket and
		// every (agent, service, currency) label tuple is emitted at most once
		// (fixes V030-P2-08). Cap total exported series strictly at
		// maxCounterSeries (4096) without summing incompatible currencies into
		// a synthetic overflow bucket, and report omitted bucket count
		// explicitly (fixes V030-P2-07).
		type agSpendKey struct {
			agent    string
			service  string
			currency string
		}
		dedup := make(map[agSpendKey]int64, len(snap.AgentSpends))
		for _, s := range snap.AgentSpends {
			k := agSpendKey{
				agent:    strings.TrimSpace(s.Agent),
				service:  s.Service,
				currency: strings.TrimSpace(s.Currency),
			}
			dedup[k] = s.SpendMinor
		}
		agSpends := make([]AgentSpendSnapshot, 0, len(dedup))
		for k, spend := range dedup {
			agSpends = append(agSpends, AgentSpendSnapshot{
				Agent:      k.agent,
				Service:    k.service,
				Currency:   k.currency,
				SpendMinor: spend,
			})
		}
		sort.Slice(agSpends, func(i, j int) bool {
			if agSpends[i].Agent != agSpends[j].Agent {
				return agSpends[i].Agent < agSpends[j].Agent
			}
			if agSpends[i].Service != agSpends[j].Service {
				return agSpends[i].Service < agSpends[j].Service
			}
			return agSpends[i].Currency < agSpends[j].Currency
		})
		omitted := 0
		if len(agSpends) > maxCounterSeries {
			omitted = len(agSpends) - maxCounterSeries
			agSpends = agSpends[:maxCounterSeries]
		}
		b.WriteString("# HELP wirefuse_agent_daily_spend_minor Current rolling 24h spend per (agent, service, currency) bucket in minor units (capped at 4096 series).\n")
		b.WriteString("# TYPE wirefuse_agent_daily_spend_minor gauge\n")
		for _, s := range agSpends {
			fmt.Fprintf(&b, "wirefuse_agent_daily_spend_minor{agent=\"%s\",service=\"%s\",currency=\"%s\"} %d\n",
				escapeLabel(s.Agent),
				escapeLabel(s.Service),
				escapeLabel(s.Currency),
				s.SpendMinor)
		}
		if omitted > 0 {
			b.WriteString("# HELP wirefuse_agent_daily_spend_omitted_buckets Number of composite daily spend buckets omitted due to the 4096 gauge series cap.\n")
			b.WriteString("# TYPE wirefuse_agent_daily_spend_omitted_buckets gauge\n")
			fmt.Fprintf(&b, "wirefuse_agent_daily_spend_omitted_buckets %d\n", omitted)
		}
	}

	// Policy reload counters & timestamp
	b.WriteString("# HELP wirefuse_policy_reloads_total Total policy hot-reload attempts by result.\n")
	b.WriteString("# TYPE wirefuse_policy_reloads_total counter\n")
	for _, res := range []string{"success", "error"} {
		fmt.Fprintf(&b, "wirefuse_policy_reloads_total{result=\"%s\"} %d\n", res, reloads[res])
	}

	b.WriteString("# HELP wirefuse_policy_reload_timestamp_seconds Unix timestamp of the last successful policy load or hot-reload.\n")
	b.WriteString("# TYPE wirefuse_policy_reload_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "wirefuse_policy_reload_timestamp_seconds %.0f\n", lastReload)

	_, _ = io.WriteString(w, b.String())
}

func normalizeLabel(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	return v
}

func escapeLabel(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "\n", "\\n")
	v = strings.ReplaceAll(v, "\"", "\\\"")
	return v
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
