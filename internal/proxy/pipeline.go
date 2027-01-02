package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/hitl"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
	"github.com/1vk3y/wirefuse/internal/signing"
)

const RequestIDHeader = "X-WireFuse-Request-ID"

var (
	errBodyTooLarge = errors.New("proxy: body exceeds max_body_bytes limit")

	// RFC 9110 §7.6.1 hop-by-hop headers (note standard singular "Trailer").
	hopByHopHeaders = map[string]struct{}{
		"Connection":          {},
		"Keep-Alive":          {},
		"Proxy-Authenticate":  {},
		"Proxy-Authorization": {},
		"Proxy-Connection":    {},
		"Te":                  {},
		"Trailer":             {},
		"Transfer-Encoding":   {},
		"Upgrade":             {},
	}
)

// txContext tracks a single proxied request across parsing, evaluation, HITL,
// durable spend reservation, upstream dispatch, response decoding/redaction,
// and terminal audit logging so every exit path maintains ledger & audit invariants.
type txContext struct {
	srv       *Server
	rt        *runtimeState
	engine    *policy.Engine
	secrets   *secrets.Store
	w         http.ResponseWriter
	r         *http.Request
	requestID string
	agentID   string
	target    string
	host      string
	port      int
	useTLS    bool
	maxBody   int64

	reqPath              string
	eval                 *policy.EvalResult
	svcName              string
	ledgerKey            string
	intentHash           string
	payee                string
	currency             string
	amountMinor          *int64
	amountDisplay        string
	approvalID           string
	spendReserveID       string
	dispatched           bool
	shadowMetricRecorded bool
}

func (s *Server) handlePipeline(w http.ResponseWriter, r *http.Request, target, host string, port int, useTLS bool) {
	var zero [32]byte
	s.handlePipelineWithAgent(w, r, target, host, port, useTLS, "", zero, false)
}

func (s *Server) handlePipelineWithAgent(w http.ResponseWriter, r *http.Request, target, host string, port int, useTLS bool, agentID string, agentDigest [32]byte, isTunnel bool) {
	rt := s.acquireRuntime()
	defer s.releaseRuntime(rt)
	s.handlePipelineWithRuntime(w, r, target, host, port, useTLS, agentID, agentDigest, isTunnel, rt)
}

func (s *Server) handlePipelineWithRuntime(w http.ResponseWriter, r *http.Request, target, host string, port int, useTLS bool, agentID string, agentDigest [32]byte, isTunnel bool, rt *runtimeState) {
	if rt == nil {
		rt = s.loadRuntime()
	}
	if rt.authErr != nil {
		s.writeJSONError(w, http.StatusServiceUnavailable, "PROXY_CONFIG_ERROR", "multi-agent proxy authentication configuration failed (fail-closed)", "", nil)
		return
	}
	if rt.agentAuth == nil {
		// Multi-agent auth is disabled in the active snapshot (e.g. after a hot
		// reload removing agents:); normalize agentID so legacy tunnels share
		// the same anonymous ledger scope as newly opened connections.
		agentID = ""
	} else if isTunnel {
		// Re-validate active CONNECT tunnel credentials against the latest hot-reloaded
		// runtime so removed/disabled agents or rotated tokens lose access immediately.
		if err := rt.agentAuth.VerifyTunnelSession(agentID, agentDigest); err != nil {
			reason := "AGENT_REVOKED"
			if errors.Is(err, ErrProxyAuthRequired) {
				reason = "PROXY_AUTH_REQUIRED"
			}
			s.metrics.IncProxyAuthFailure(reason)
			if s.audit != nil {
				_, _ = s.audit.Record(audit.Event{
					AgentID:    agentID,
					EventType:  "PROXY_AUTH_FAILED",
					Method:     r.Method,
					Host:       target,
					Path:       r.URL.Path,
					Decision:   "DENY",
					Reason:     reason,
					HTTPStatus: http.StatusProxyAuthRequired,
					Note:       err.Error(),
				})
			}
			w.Header().Set("Proxy-Authenticate", `Basic realm="WireFuse"`)
			s.writeJSONError(w, http.StatusProxyAuthRequired, reason, "agent tunnel credentials are no longer valid; re-authenticate", "", nil)
			return
		}
	}

	var maxBody int64 = policy.DefaultMaxBodyBytes
	if rt.engine != nil && rt.engine.Config() != nil && rt.engine.Config().Defaults.MaxBodyBytes > 0 {
		maxBody = rt.engine.Config().Defaults.MaxBodyBytes
	}
	reqPath := r.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}

	tx := &txContext{
		srv:       s,
		rt:        rt,
		engine:    rt.engine,
		secrets:   rt.secrets,
		w:         w,
		r:         r,
		requestID: newRequestID(),
		agentID:   agentID,
		target:    target,
		host:      host,
		port:      port,
		useTLS:    useTLS,
		maxBody:   maxBody,
		reqPath:   reqPath,
	}
	w.Header().Set(RequestIDHeader, tx.requestID)

	// Stage 1: Materialize capped request body.
	rawBody, err := readCappedBody(r.Body, maxBody)
	if err != nil {
		status := http.StatusBadGateway
		code := "REQUEST_READ_ERROR"
		msg := "failed to read request body"
		if errors.Is(err, errBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
			code = "REQUEST_TOO_LARGE"
			msg = "request body exceeds WireFuse max_body_bytes limit"
		}
		_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), code, status, false, "")
		tx.incRequestMetric(string(policy.DecisionDeny), code)
		tx.writeError(status, code, msg, nil)
		return
	}

	// Stage 2: Semantic policy evaluation & durable daily-spend reservation.
	if !tx.evaluatePolicy(rawBody) {
		return
	}

	// Reject compressed request bodies on services that inspect payload semantics
	// so compressed bodies cannot create upstream parser differentials. In shadow
	// mode, record the would-be rejection without interrupting live traffic.
	if tx.eval.Service != nil && tx.eval.Service.Extract != nil {
		if ce := strings.TrimSpace(r.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
			if tx.eval.Shadow {
				tx.eval.ShadowWouldDecision = policy.DecisionDeny
				tx.eval.ShadowWouldReason = "UNSUPPORTED_REQUEST_ENCODING"
			} else {
				tx.rejectPreDispatch("REQUEST_DENIED", http.StatusUnsupportedMediaType, "UNSUPPORTED_REQUEST_ENCODING", "compressed request bodies are not permitted on policy-inspected endpoints", "", nil)
				return
			}
		}
	}

	// Record finalized shadow-mode dry-run prediction immediately after Stage 2
	// so any downstream secret error, upstream network disconnect, or response
	// read failure still reflects the policy prediction in metrics (V020-P2-03).
	tx.recordShadowWouldOnce()

	// Stage 3: Per-intent single-use HITL approval gate.
	if !tx.enforceHITL() {
		return
	}

	// Stage 4: Build outbound request (forwarding canonicalized body when parsed)
	// + scoped Zero-Secret credential injection.
	outReq, redactor, ok := tx.buildOutboundRequest(rawBody)
	if !ok {
		return
	}

	// Stage 5: Pre-dispatch durable audit + ledger DISPATCHING transition + upstream send.
	resp, ok := tx.dispatchUpstream(outReq)
	if !ok {
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Stage 6: Bounded response reading, single-layer fail-closed decoding,
	// precompiled 5-layer redaction, durable ledger/audit commit, and response flush.
	tx.handleResponse(resp, redactor)
}

func (tx *txContext) evaluatePolicy(rawBody []byte) bool {
	eval := tx.engine.EvaluateRequest(policy.EvalInput{
		RequestID: tx.requestID,
		AgentID:   tx.agentID,
		Method:    tx.r.Method,
		Host:      tx.host,
		Port:      tx.port,
		UseTLS:    tx.useTLS,
		Path:      tx.reqPath,
		RawPath:   tx.r.URL.RawPath,
		RawQuery:  tx.r.URL.RawQuery,
		Body:      rawBody,
	})
	tx.eval = eval
	if eval.NormalizedPath != "" {
		tx.reqPath = eval.NormalizedPath
	}
	if eval.Service != nil {
		tx.svcName = eval.Service.Name
	}
	tx.ledgerKey = eval.LedgerKey
	if tx.ledgerKey == "" {
		tx.ledgerKey = tx.svcName
	}
	if eval.Intent != nil {
		tx.intentHash = eval.Intent.IntentHash
		tx.payee = eval.Intent.Payee
		tx.currency = eval.Intent.Currency
		tx.amountMinor = eval.Intent.AmountMinor
		tx.amountDisplay = eval.Intent.AmountDisplay
	}
	tx.spendReserveID = eval.SpendReserveID

	if eval.Decision == policy.DecisionDeny {
		status := http.StatusForbidden
		if eval.StateError {
			status = http.StatusServiceUnavailable
		}
		tx.rejectPreDispatch("REQUEST_DENIED", status, eval.ReasonCode, eval.Message, "", nil)
		return false
	}
	return true
}

func (tx *txContext) enforceHITL() bool {
	if tx.eval.Decision != policy.DecisionEscalate {
		return true
	}
	if tx.srv.gate == nil {
		tx.rejectPreDispatch("REQUEST_DENIED", http.StatusServiceUnavailable, "HITL_UNAVAILABLE", "approval required but HITL gate is not configured (fail-closed)", "", nil)
		return false
	}

	var snapMode string
	var snapTTL time.Duration
	if tx.engine != nil && tx.engine.Config() != nil {
		snapMode = tx.engine.Config().Defaults.ApprovalMode
		snapTTL = tx.engine.Config().ApprovalTTLDuration()
	}

	waitStart := time.Now()
	hitlReq := hitl.Request{
		RequestID:     tx.requestID,
		AgentID:       tx.agentID,
		Service:       tx.svcName,
		Method:        tx.r.Method,
		Host:          tx.target,
		Path:          tx.reqPath,
		IntentHash:    tx.intentHash,
		AmountMinor:   tx.amountMinor,
		AmountDisplay: tx.amountDisplay,
		Payee:         tx.payee,
		Currency:      tx.currency,
		Reason:        tx.eval.Message,
		ApprovalID:    strings.TrimSpace(tx.r.Header.Get(hitl.ApprovalHeader)),
		Mode:          snapMode,
		TTL:           snapTTL,
	}
	if tx.eval.FXRate != "" {
		hitlReq.LedgerAmountMinor = tx.eval.LedgerAmountMinor
		hitlReq.LedgerCurrency = tx.eval.LedgerCurrency
		hitlReq.FXRate = tx.eval.FXRate
	}
	outcome := tx.srv.gate.Authorize(tx.r.Context(), hitlReq)
	tx.srv.metrics.ObserveApprovalWait(time.Since(waitStart))
	tx.approvalID = outcome.Ticket.ID

	if outcome.Pending {
		// Release pre-dispatch capacity until the retried call actually consumes its single-use grant.
		if rerr := tx.releasePreDispatchSpend(); rerr != nil {
			_ = tx.recordAudit("STATE_PERSISTENCE_ERROR", string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR", http.StatusServiceUnavailable, false, rerr.Error())
			tx.incRequestMetric(string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR")
			tx.w.Header().Set("X-WireFuse-Decision", "DENY")
			tx.writeError(http.StatusServiceUnavailable, "STATE_PERSISTENCE_ERROR", "failed to release pre-dispatch spend reservation (fail-closed)", nil)
			return false
		}
		if err := tx.recordAudit("REQUEST_ESCALATED", string(policy.DecisionEscalate), tx.eval.ReasonCode, http.StatusPreconditionRequired, false, ""); err != nil {
			tx.failPreDispatchAudit(err)
			return false
		}
		tx.incRequestMetric(string(policy.DecisionEscalate), tx.eval.ReasonCode)
		ticketStatus := string(outcome.Ticket.Status)
		if ticketStatus == "" {
			ticketStatus = string(hitl.StatusPending)
		}
		tx.w.Header().Set("X-WireFuse-Decision", "ESCALATE")
		tx.writeJSONPayload(http.StatusPreconditionRequired, map[string]any{
			"error":          "APPROVAL_REQUIRED",
			"status":         ticketStatus,
			"retry_required": true,
			"request_id":     tx.requestID,
			"approval_id":    outcome.Ticket.ID,
			"intent_hash":    tx.intentHash,
			"expires_at":     outcome.Ticket.ExpiresAt,
			"message":        tx.eval.Message,
			"hint":           "Approve this exact intent and retry with identical payload (optionally passing X-WireFuse-Approval-ID).",
		})
		return false
	}

	if !outcome.Approved {
		status := http.StatusForbidden
		code := "APPROVAL_DENIED"
		// Operator denial is already logged as APPROVAL_DENIED by Gate.AuditSink;
		// log the HTTP request rejection as REQUEST_DENIED to avoid duplicate APPROVAL_DENIED events.
		evType := "REQUEST_DENIED"
		switch {
		case errors.Is(outcome.Err, hitl.ErrAuditFailed):
			code = "AUDIT_UNAVAILABLE"
			evType = "AUDIT_UNAVAILABLE"
			status = http.StatusServiceUnavailable
		case errors.Is(outcome.Err, hitl.ErrIntentMismatch):
			code = "INTENT_MISMATCH"
			evType = "INTENT_MISMATCH"
		case errors.Is(outcome.Err, hitl.ErrGrantConsumed):
			code = "GRANT_ALREADY_CONSUMED"
		case errors.Is(outcome.Err, hitl.ErrGrantExpired), errors.Is(outcome.Err, hitl.ErrApprovalTimeout):
			code = "APPROVAL_EXPIRED"
			status = http.StatusRequestTimeout
		case errors.Is(outcome.Err, hitl.ErrTicketNotFound):
			code = "APPROVAL_NOT_FOUND"
		case errors.Is(outcome.Err, hitl.ErrTooManyPending), errors.Is(outcome.Err, hitl.ErrGateClosed):
			code = "HITL_UNAVAILABLE"
			status = http.StatusServiceUnavailable
		}
		tx.rejectPreDispatch(evType, status, code, outcome.Err.Error(), outcome.Ticket.DecisionNote, nil)
		return false
	}

	if err := tx.recordAudit("GRANT_CONSUMED", string(policy.DecisionAllow), "SINGLE_USE_GRANT_CONSUMED", 0, false, outcome.Ticket.DecisionNote); err != nil {
		tx.failPreDispatchAudit(err)
		return false
	}
	tx.srv.metrics.IncApprovalDecision("consumed")
	return true
}

func (tx *txContext) buildOutboundRequest(rawBody []byte) (*http.Request, *secrets.Redactor, bool) {
	scheme := "http"
	if tx.useTLS {
		scheme = "https"
	}
	// Never forward unvalidated RawPath; emit strictly validated canonical path.
	// Preserve ForceQuery so explicit trailing '?' is forwarded transparently
	// unless query injection rewrites RawQuery (aligns with V030-P2-01).
	outURL := &url.URL{
		Scheme:     scheme,
		Host:       tx.target,
		Path:       tx.reqPath,
		ForceQuery: tx.r.URL.ForceQuery,
		RawQuery:   tx.r.URL.RawQuery,
	}

	// Forward the exact canonicalized body inspected by the policy engine so
	// parser differentials (JSON duplicate/case keys, form encoding) cannot occur.
	// In shadow mode, preserve the raw payload intact so dry-run observation is
	// strictly non-intrusive even when requests contain non-standard payloads.
	outBody := rawBody
	if !tx.eval.Shadow && tx.eval.Service != nil && tx.eval.Service.Extract != nil && tx.eval.Intent != nil && len(tx.eval.Intent.CanonicalBody) > 0 {
		outBody = tx.eval.Intent.CanonicalBody
	}

	var extraInjected []string
	if tx.eval.Service != nil {
		if len(tx.eval.Service.Inject.Query) > 0 {
			// Explicitly parse query parameters instead of outURL.Query() so raw
			// semicolons or malformed escapes are NEVER silently dropped (V030-P1-06).
			q, qerr := url.ParseQuery(outURL.RawQuery)
			if qerr != nil {
				tx.rejectPreDispatch("REQUEST_DENIED", http.StatusBadRequest, "INVALID_QUERY", "cannot safely inject query parameters into malformed query string: "+qerr.Error(), qerr.Error(), nil)
				return nil, nil, false
			}
			for k, tmpl := range tx.eval.Service.Inject.Query {
				val, used, serr := tx.secrets.RenderTemplate(tmpl)
				if serr != nil {
					tx.failSecretError(serr)
					return nil, nil, false
				}
				extraInjected = append(extraInjected, used...)
				q.Set(k, val)
			}
			outURL.RawQuery = q.Encode()
			outURL.ForceQuery = false
		}
		// Never perform raw string template replacement over content-encoded
		// (e.g. gzip/deflate) payloads; treat encoded request bodies as opaque
		// bytes so passthrough compression stays valid (fixes V020-P1-03).
		ce := strings.TrimSpace(tx.r.Header.Get("Content-Encoding"))
		isEncodedBody := ce != "" && !strings.EqualFold(ce, "identity")
		if tx.eval.Service.Inject.BodySubstitution && !isEncodedBody && len(outBody) > 0 && secrets.ContainsPlaceholder(string(outBody)) {
			allowed := tx.eval.Service.Inject.AllowedSecretSet()
			if len(allowed) == 0 {
				tx.failSecretError(secrets.ErrSecretNotAllowed)
				return nil, nil, false
			}
			rendered, used, serr := tx.secrets.RenderTemplateScoped(string(outBody), allowed)
			if serr != nil {
				tx.failSecretError(serr)
				return nil, nil, false
			}
			extraInjected = append(extraInjected, used...)
			outBody = []byte(rendered)
		}
	}

	outReq, err := http.NewRequestWithContext(tx.r.Context(), tx.r.Method, outURL.String(), bytes.NewReader(outBody))
	if err != nil {
		tx.rejectPreDispatch("REQUEST_DENIED", http.StatusBadGateway, "UPSTREAM_BUILD_ERROR", err.Error(), "", nil)
		return nil, nil, false
	}
	outReq.Host = canonicalHostHeader(scheme, tx.target)
	outReq.ContentLength = int64(len(outBody))

	copyForwardHeaders(tx.r.Header, outReq.Header)
	outReq.Header.Del(hitl.ApprovalHeader)
	outReq.Header.Del(RequestIDHeader)

	if tx.eval.Service != nil {
		for k, tmpl := range tx.eval.Service.Inject.Headers {
			val, used, serr := tx.secrets.RenderTemplate(tmpl)
			if serr != nil {
				tx.failSecretError(serr)
				return nil, nil, false
			}
			extraInjected = append(extraInjected, used...)
			outReq.Header.Set(k, val)
		}
		// Compute proxy-side dynamic cryptographic signature (generic HMAC or AWS SigV4)
		// strictly AFTER canonical body stabilization, HITL approval, and injection.
		if tx.eval.Service.Sign != nil {
			reqSigner := tx.srv.signer
			if reqSigner == nil {
				reqSigner = signing.DefaultSigner()
			}
			signUsed, serr := reqSigner.SignRequest(outReq, outBody, tx.eval.Service.Sign, tx.secrets, time.Now().UTC())
			if serr != nil {
				if strings.Contains(serr.Error(), "cannot safely rewrite query string") {
					tx.rejectPreDispatch("REQUEST_DENIED", http.StatusBadRequest, "INVALID_QUERY", serr.Error(), serr.Error(), nil)
				} else {
					tx.failSecretError(serr)
				}
				return nil, nil, false
			}
			extraInjected = append(extraInjected, signUsed...)
		}
	}

	var redactor *secrets.Redactor
	if tx.secrets != nil {
		redactor = tx.secrets.Redactor()
	}
	if redactor == nil && len(extraInjected) > 0 {
		redactor = secrets.NewRedactor(extraInjected)
	}
	if !redactor.Empty() {
		outReq.Header.Set("Accept-Encoding", "identity")
	}

	return outReq, redactor, true
}

func (tx *txContext) dispatchUpstream(outReq *http.Request) (*http.Response, bool) {
	// 0. Select upstream transport (enforcing per-service mTLS fail-closed BEFORE
	// auditing dispatch or transitioning the spend ledger).
	upstreamRT := tx.srv.upstream
	if !tx.srv.useCustomRT && tx.eval.Service != nil && tx.eval.Service.TLS != nil {
		if tx.rt == nil || tx.rt.mtlsErr != nil {
			errMsg := "upstream mTLS transport configuration failed (fail-closed)"
			if tx.rt != nil && tx.rt.mtlsErr != nil {
				errMsg = tx.rt.mtlsErr.Error()
			}
			tx.rejectPreDispatch("REQUEST_DENIED", http.StatusServiceUnavailable, "MTLS_CONFIG_ERROR", errMsg, errMsg, nil)
			return nil, false
		}
		tr, ok := tx.rt.serviceTransports[tx.svcName]
		if !ok || tr == nil {
			tx.rejectPreDispatch("REQUEST_DENIED", http.StatusServiceUnavailable, "MTLS_CONFIG_ERROR", "upstream mTLS transport missing for service (fail-closed)", "", nil)
			return nil, false
		}
		upstreamRT = tr
	}

	// 1. Re-check ledger health right before dispatch (fail-closed if another
	// concurrent transaction tripped ErrStateBroken during HITL wait).
	if tx.eval.Service != nil && tx.engine.State() != nil {
		if err := tx.engine.State().CheckWritable(); err != nil {
			_ = tx.releasePreDispatchSpend()
			_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR", http.StatusServiceUnavailable, false, err.Error())
			tx.incRequestMetric(string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR")
			tx.w.Header().Set("X-WireFuse-Decision", "DENY")
			tx.writeError(http.StatusServiceUnavailable, "STATE_PERSISTENCE_ERROR", "state store unavailable before dispatch (fail-closed)", nil)
			return nil, false
		}
	}

	// 2. Fail-closed pre-dispatch audit entry BEFORE sending money/side-effect upstream.
	preDecision := string(policy.DecisionAllow)
	if tx.eval.Shadow {
		preDecision = "SHADOW_ALLOW"
	}
	if err := tx.recordAudit("REQUEST_DISPATCHING", preDecision, tx.eval.ReasonCode, 0, false, ""); err != nil {
		tx.failPreDispatchAudit(err)
		return nil, false
	}

	// 3. Durably mark spend reservation DISPATCHING before RoundTrip so any
	// post-send I/O ambiguity never erroneously refunds the 24h spend ledger.
	if tx.ledgerKey != "" && tx.spendReserveID != "" {
		if err := tx.engine.State().MarkDispatched(tx.ledgerKey, tx.spendReserveID); err != nil {
			_ = tx.releasePreDispatchSpend()
			_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR", http.StatusServiceUnavailable, false, err.Error())
			tx.incRequestMetric(string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR")
			tx.w.Header().Set("X-WireFuse-Decision", "DENY")
			tx.writeError(http.StatusServiceUnavailable, "STATE_PERSISTENCE_ERROR", "failed to persist dispatch ledger state (fail-closed)", nil)
			return nil, false
		}
		tx.dispatched = true
	}

	// 4. Execute upstream call within an explicit end-to-end transaction timeout budget.
	upCtx, cancel := withMaxTimeout(outReq.Context(), tx.srv.upstreamTimeout)
	outReq = outReq.WithContext(upCtx)

	resp, err := upstreamRT.RoundTrip(outReq)
	if err != nil {
		cancel()
		code := "UPSTREAM_OUTCOME_UNKNOWN"
		evType := "UPSTREAM_OUTCOME_UNKNOWN"
		status := http.StatusBadGateway
		extra := map[string]any{
			"upstream_outcome": "unknown",
			"do_not_retry":     true,
		}
		if errors.Is(err, ErrPrivateIPBlocked) {
			code = "SSRF_BLOCKED"
			evType = "SSRF_BLOCKED"
			status = http.StatusForbidden
			extra["upstream_outcome"] = "blocked_before_connect"
			extra["do_not_retry"] = false
		}
		// Never blindly refund after entering DISPATCHING; mark UNKNOWN so 24h cap holds conservatively.
		if tx.ledgerKey != "" && tx.spendReserveID != "" {
			if merr := tx.engine.State().MarkUnknown(tx.ledgerKey, tx.spendReserveID); merr != nil {
				tx.srv.logger.Error("failed to mark spend entry UNKNOWN", "request_id", tx.requestID, "err", merr)
				extra["ledger_persistence_error"] = true
			}
		}
		_ = tx.recordAudit(evType, "UNKNOWN", code, status, false, err.Error())
		tx.incRequestMetric("UNKNOWN", code)
		tx.writeError(status, code, err.Error(), extra)
		return nil, false
	}

	resp.Body = &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancel}
	return resp, true
}

func (tx *txContext) handleResponse(resp *http.Response, redactor *secrets.Redactor) {
	// 1. Durably commit spend ledger BEFORE returning success to caller (R-P0-01).
	if tx.ledgerKey != "" && tx.spendReserveID != "" {
		if err := tx.engine.State().MarkCommitted(tx.ledgerKey, tx.spendReserveID); err != nil {
			tx.srv.logger.Error("failed to persist terminal COMMITTED spend state", "request_id", tx.requestID, "err", err)
			_ = tx.recordAudit("LEDGER_PERSISTENCE_FAILED", "UNKNOWN", "LEDGER_PERSISTENCE_FAILED", http.StatusServiceUnavailable, false, err.Error())
			tx.incRequestMetric("UNKNOWN", "LEDGER_PERSISTENCE_FAILED")
			tx.failPostDispatchPersistence(
				"LEDGER_PERSISTENCE_FAILED",
				"upstream executed request, but terminal spend ledger persistence failed; do NOT blindly retry — reconcile using request_id",
				resp.StatusCode,
			)
			return
		}
	}

	isHead := tx.r.Method == http.MethodHead
	isNoContent := resp.StatusCode == http.StatusNoContent
	isNotModified := resp.StatusCode == http.StatusNotModified
	isBodyless := isHead || isNoContent || isNotModified

	var respBody []byte
	if !isBodyless {
		var err error
		respBody, err = readCappedBody(resp.Body, tx.maxBody)
		if err != nil {
			code := "UPSTREAM_READ_ERROR"
			msg := "failed reading upstream response body"
			if errors.Is(err, errBodyTooLarge) {
				code = "RESPONSE_TOO_LARGE"
				msg = "upstream response exceeds WireFuse max_body_bytes"
			}
			_ = tx.recordAudit(code, "ERROR", code, http.StatusBadGateway, false, err.Error())
			tx.incRequestMetric("ERROR", code)
			tx.writeError(http.StatusBadGateway, code, msg, map[string]any{
				"upstream_executed": true,
				"upstream_status":   resp.StatusCode,
				"do_not_retry":      true,
			})
			return
		}
	}

	outHeaders := resp.Header.Clone()
	decodedModified := false
	if !isBodyless && !redactor.Empty() {
		decoded, didDecode, derr := decodeResponseBodyStrict(outHeaders, respBody, tx.maxBody)
		if derr != nil {
			code := "RESPONSE_ENCODING_UNSUPPORTED"
			msg := derr.Error()
			if errors.Is(derr, errBodyTooLarge) {
				code = "RESPONSE_TOO_LARGE"
				msg = "decompressed upstream response exceeds WireFuse max_body_bytes"
			}
			_ = tx.recordAudit("RESPONSE_DECODE_FAILED", "ERROR", code, http.StatusBadGateway, false, derr.Error())
			tx.incRequestMetric("ERROR", code)
			tx.writeError(http.StatusBadGateway, code, msg, map[string]any{
				"upstream_executed": true,
				"upstream_status":   resp.StatusCode,
				"do_not_retry":      true,
			})
			return
		}
		if didDecode {
			respBody = decoded
			decodedModified = true
			outHeaders.Del("Content-Encoding")
			outHeaders.Del("Content-MD5")
			outHeaders.Del("ETag")
		}
	}

	headerRedacted := redactor.RedactHeaders(outHeaders)
	redactedBody, bodyRedacted := redactor.RedactBytes(respBody)
	wasRedacted := headerRedacted || bodyRedacted
	if bodyRedacted {
		outHeaders.Del("Content-MD5")
		outHeaders.Del("ETag")
	}

	// Stage all response headers into a detached header map FIRST so a terminal
	// audit write failure never leaks upstream headers or stale Content-Length
	// into the 503 error response (fixes R-P0-02).
	stagedHeaders := make(http.Header)
	preserveCL := isHead || isNotModified
	copyResponseHeaders(outHeaders, stagedHeaders, preserveCL, decodedModified || bodyRedacted)
	if isNoContent {
		// RFC 9110 §8.6: A server MUST NOT send a Content-Length header field in any 204 response.
		stagedHeaders.Del("Content-Length")
	} else if !isBodyless {
		stagedHeaders.Set("Content-Length", strconv.Itoa(len(redactedBody)))
	}
	stagedHeaders.Set(RequestIDHeader, tx.requestID)
	finalDecision := string(policy.DecisionAllow)
	if tx.eval.Shadow {
		finalDecision = "SHADOW_ALLOW"
		stagedHeaders.Set("X-WireFuse-Decision", "SHADOW_ALLOW")
		stagedHeaders.Set("X-WireFuse-Shadow-Would-Decision", string(tx.eval.ShadowWouldDecision))
		stagedHeaders.Set("X-WireFuse-Shadow-Would-Reason", tx.eval.ShadowWouldReason)
	} else {
		stagedHeaders.Set("X-WireFuse-Decision", "ALLOW")
	}
	if wasRedacted {
		stagedHeaders.Set("X-WireFuse-Redacted", "true")
	}

	// 2. Durably record terminal REQUEST_ALLOWED audit BEFORE writing any headers/body to client.
	if err := tx.recordAudit("REQUEST_ALLOWED", finalDecision, tx.eval.ReasonCode, resp.StatusCode, wasRedacted, ""); err != nil {
		tx.srv.logger.Error("terminal audit log write failed after upstream execution", "request_id", tx.requestID, "err", err)
		tx.incRequestMetric("UNKNOWN", "AUDIT_UNAVAILABLE")
		tx.failPostDispatchPersistence(
			"AUDIT_UNAVAILABLE",
			"upstream executed request, but terminal audit chain persistence failed; do NOT blindly retry — reconcile using request_id",
			resp.StatusCode,
		)
		return
	}

	tx.incRequestMetric(finalDecision, tx.eval.ReasonCode)
	tx.recordShadowWouldOnce()
	if wasRedacted {
		tx.srv.metrics.IncSecretRedacted(tx.svcName)
	}

	// 3. Commit staged headers and flush response within bounded downstream write deadline.
	dst := tx.w.Header()
	for k := range dst {
		delete(dst, k)
	}
	for k, vv := range stagedHeaders {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
	rc := http.NewResponseController(tx.w)
	_ = rc.SetWriteDeadline(time.Now().Add(defaultDownstreamWriteTimeout))
	tx.w.WriteHeader(resp.StatusCode)
	if !isBodyless && len(redactedBody) > 0 {
		if _, werr := tx.w.Write(redactedBody); werr != nil {
			tx.srv.logger.Warn("downstream response body write failed", "request_id", tx.requestID, "err", werr)
		}
	}
}

// decodeResponseBodyStrict is WireFuse's single authoritative response decoding
// layer when secret redaction is active. Supports gzip and standard HTTP
// deflate (RFC 9110 §8.4.1.2 zlib wrapper, with bounded fallback to raw deflate),
// failing closed on unsupported encodings (br, zstd, stacked encodings) or
// malformed/oversized compressed streams.
func decodeResponseBodyStrict(headers http.Header, raw []byte, maxBytes int64) ([]byte, bool, error) {
	ceValues := headers.Values("Content-Encoding")
	if len(ceValues) == 0 {
		return raw, false, nil
	}
	var tokens []string
	for _, v := range ceValues {
		for _, part := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t != "" && t != "identity" {
				tokens = append(tokens, t)
			}
		}
	}
	if len(tokens) == 0 {
		return raw, false, nil
	}
	if len(tokens) > 1 {
		return nil, false, fmt.Errorf("unsupported stacked Content-Encoding %q (fail-closed for secret redaction)", strings.Join(tokens, ", "))
	}

	switch tokens[0] {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, fmt.Errorf("invalid gzip response body: %w", err)
		}
		defer func() { _ = gr.Close() }()
		decoded, err := readCappedBody(gr, maxBytes)
		if err != nil {
			return nil, false, err
		}
		return decoded, true, nil
	case "deflate":
		// RFC 9110 §8.4.1.2 specifies zlib-wrapped deflate as the standard HTTP deflate format.
		if zr, zerr := zlib.NewReader(bytes.NewReader(raw)); zerr == nil {
			decoded, derr := readCappedBody(zr, maxBytes)
			_ = zr.Close()
			if derr == nil {
				return decoded, true, nil
			}
			if errors.Is(derr, errBodyTooLarge) {
				return nil, false, derr
			}
		}
		// Compatibility fallback for legacy servers emitting raw RFC 1951 deflate streams.
		fr := flate.NewReader(bytes.NewReader(raw))
		decoded, ferr := readCappedBody(fr, maxBytes)
		_ = fr.Close()
		if ferr != nil {
			return nil, false, fmt.Errorf("invalid deflate response body: %w", ferr)
		}
		return decoded, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported Content-Encoding %q (fail-closed for secret redaction)", tokens[0])
	}
}

func (tx *txContext) releasePreDispatchSpend() error {
	if tx.dispatched || tx.ledgerKey == "" || tx.spendReserveID == "" {
		return nil
	}
	resID := tx.spendReserveID
	tx.spendReserveID = ""
	if err := tx.engine.State().ReleaseSpend(tx.ledgerKey, resID); err != nil {
		tx.srv.logger.Error("failed to release pre-dispatch spend reservation", "request_id", tx.requestID, "err", err)
		return err
	}
	return nil
}

// rejectPreDispatch releases any pre-dispatch spend reservation, records an
// audit event preserving the original rejection reason, and upgrades the HTTP
// response to 503 STATE_PERSISTENCE_ERROR if releasing spend failed (RC-P2-02).
func (tx *txContext) rejectPreDispatch(evType string, status int, code, msg, auditNote string, extra map[string]any) {
	if rerr := tx.releasePreDispatchSpend(); rerr != nil {
		note := fmt.Sprintf("original_reason=%s; release_spend_error=%v", code, rerr)
		if auditNote != "" {
			note = auditNote + "; " + note
		}
		_ = tx.recordAudit("STATE_PERSISTENCE_ERROR", string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR", http.StatusServiceUnavailable, false, note)
		tx.incRequestMetric(string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR")
		tx.w.Header().Set("X-WireFuse-Decision", "DENY")
		outExtra := map[string]any{
			"original_error":    code,
			"upstream_executed": false,
		}
		for k, v := range extra {
			outExtra[k] = v
		}
		tx.writeError(http.StatusServiceUnavailable, "STATE_PERSISTENCE_ERROR", "failed to release pre-dispatch spend reservation (fail-closed)", outExtra)
		return
	}
	_ = tx.recordAudit(evType, string(policy.DecisionDeny), code, status, false, auditNote)
	tx.incRequestMetric(string(policy.DecisionDeny), code)
	tx.w.Header().Set("X-WireFuse-Decision", "DENY")
	tx.writeError(status, code, msg, extra)
}

func (tx *txContext) incRequestMetric(decision, reason string) {
	tx.srv.metrics.IncRequest(tx.svcName, decision, reason)
	tx.srv.metrics.IncAgentRequest(tx.agentID, tx.svcName, decision, reason)
}

func (tx *txContext) failSecretError(err error) {
	status := http.StatusBadGateway
	code := "SECRET_UNAVAILABLE"
	if errors.Is(err, secrets.ErrSecretNotAllowed) {
		status = http.StatusForbidden
		code = "SECRET_SCOPE_DENIED"
	}
	tx.rejectPreDispatch("REQUEST_DENIED", status, code, err.Error(), err.Error(), nil)
}

func (tx *txContext) failPreDispatchAudit(err error) {
	tx.srv.logger.Error("pre-dispatch audit log write failed (fail-closed)", "request_id", tx.requestID, "err", err)
	if rerr := tx.releasePreDispatchSpend(); rerr != nil {
		tx.incRequestMetric(string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR")
		tx.w.Header().Set("X-WireFuse-Decision", "DENY")
		tx.writeError(http.StatusServiceUnavailable, "STATE_PERSISTENCE_ERROR", "pre-dispatch audit failed and releasing spend reservation also failed (fail-closed)", map[string]any{
			"original_error":    "AUDIT_UNAVAILABLE",
			"upstream_executed": false,
		})
		return
	}
	tx.incRequestMetric(string(policy.DecisionDeny), "AUDIT_UNAVAILABLE")
	tx.w.Header().Set("X-WireFuse-Decision", "DENY")
	tx.writeError(http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "audit chain persistence failed before upstream dispatch (fail-closed)", map[string]any{
		"upstream_executed": false,
	})
}

func (tx *txContext) failPostDispatchPersistence(code, msg string, upstreamStatus int) {
	tx.w.Header().Set("X-WireFuse-Decision", "UNKNOWN")
	tx.writeError(http.StatusServiceUnavailable, code, msg, map[string]any{
		"upstream_executed": true,
		"upstream_status":   upstreamStatus,
		"do_not_retry":      true,
	})
}

func (tx *txContext) writeError(status int, code, msg string, extra map[string]any) {
	payload := map[string]any{
		"error":      code,
		"message":    msg,
		"request_id": tx.requestID,
	}
	if tx.intentHash != "" {
		payload["intent_hash"] = tx.intentHash
	}
	for k, v := range extra {
		payload[k] = v
	}
	tx.writeJSONPayload(status, payload)
}

func (tx *txContext) writeJSONPayload(status int, payload map[string]any) {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"error":"INTERNAL_ENCODE_ERROR"}`)
	}
	body = append(body, '\n')

	hdr := tx.w.Header()
	// Ensure no stale Content-Encoding or mismatched Content-Length remains on error responses.
	hdr.Del("Content-Encoding")
	hdr.Del("Transfer-Encoding")
	hdr.Set(RequestIDHeader, tx.requestID)
	if tx.eval != nil && tx.eval.Shadow {
		hdr.Set("X-WireFuse-Shadow-Would-Decision", string(tx.eval.ShadowWouldDecision))
		hdr.Set("X-WireFuse-Shadow-Would-Reason", tx.eval.ShadowWouldReason)
	}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))

	rc := http.NewResponseController(tx.w)
	_ = rc.SetWriteDeadline(time.Now().Add(defaultDownstreamWriteTimeout))
	tx.w.WriteHeader(status)
	if _, werr := tx.w.Write(body); werr != nil {
		tx.srv.logger.Warn("downstream JSON response write failed", "request_id", tx.requestID, "err", werr)
	}
}

func (tx *txContext) recordShadowWouldOnce() {
	if tx.shadowMetricRecorded || tx.eval == nil || !tx.eval.Shadow {
		return
	}
	tx.shadowMetricRecorded = true
	tx.srv.metrics.IncShadowWould(tx.svcName, string(tx.eval.ShadowWouldDecision), tx.eval.ShadowWouldReason)
}

func (tx *txContext) recordAudit(evType, decision, reason string, httpStatus int, redacted bool, note string) error {
	if tx.srv.audit == nil {
		return nil
	}
	ev := audit.Event{
		RequestID:      tx.requestID,
		AgentID:        tx.agentID,
		EventType:      evType,
		Service:        tx.svcName,
		Method:         tx.r.Method,
		Host:           tx.target,
		Path:           tx.reqPath,
		IntentHash:     tx.intentHash,
		AmountMinor:    tx.amountMinor,
		Payee:          tx.payee,
		Currency:       tx.currency,
		Decision:       decision,
		Reason:         reason,
		HTTPStatus:     httpStatus,
		ApprovalID:     tx.approvalID,
		Note:           note,
		SecretRedacted: redacted,
	}
	if tx.eval != nil {
		if tx.eval.Shadow {
			ev.Shadow = true
			ev.ShadowWouldDecision = string(tx.eval.ShadowWouldDecision)
			ev.ShadowWouldReason = tx.eval.ShadowWouldReason
		}
		if tx.eval.FXRate != "" {
			ev.LedgerAmountMinor = tx.eval.LedgerAmountMinor
			ev.LedgerCurrency = tx.eval.LedgerCurrency
			ev.FXRate = tx.eval.FXRate
		}
	}
	_, err := tx.srv.audit.Record(ev)
	if err != nil {
		tx.srv.logger.Error("audit log write failed", "request_id", tx.requestID, "event", evType, "err", err)
	}
	return err
}

func readCappedBody(rc io.Reader, maxBytes int64) ([]byte, error) {
	if rc == nil {
		return nil, nil
	}
	lr := io.LimitReader(rc, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (%d bytes)", errBodyTooLarge, maxBytes)
	}
	return data, nil
}

func dynamicHopByHop(h http.Header) map[string]struct{} {
	var extra map[string]struct{}
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			ck := http.CanonicalHeaderKey(strings.TrimSpace(tok))
			if ck == "" {
				continue
			}
			if extra == nil {
				extra = make(map[string]struct{})
			}
			extra[ck] = struct{}{}
		}
	}
	return extra
}

func copyForwardHeaders(src, dst http.Header) {
	dynHop := dynamicHopByHop(src)
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[ck]; hop {
			continue
		}
		if _, hop := dynHop[ck]; hop {
			continue
		}
		if ck == "Content-Length" {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(src, dst http.Header, preserveContentLength bool, bodyModified bool) {
	dynHop := dynamicHopByHop(src)
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[ck]; hop {
			continue
		}
		if _, hop := dynHop[ck]; hop {
			continue
		}
		if ck == "Content-Length" && (!preserveContentLength || bodyModified) {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func canonicalHostHeader(scheme, target string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return target
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.ContainsRune(host, ':') {
			return "[" + host + "]"
		}
		return host
	}
	return target
}

func (s *Server) writeJSONError(w http.ResponseWriter, status int, code, msg, intentHash string, extra map[string]any) {
	resp := map[string]any{
		"error":   code,
		"message": msg,
	}
	if intentHash != "" {
		resp["intent_hash"] = intentHash
	}
	for k, v := range extra {
		resp[k] = v
	}
	body, err := json.Marshal(resp)
	if err != nil {
		body = []byte(`{"error":"INTERNAL_ENCODE_ERROR"}`)
	}
	body = append(body, '\n')
	w.Header().Del("Content-Encoding")
	w.Header().Del("Transfer-Encoding")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(defaultDownstreamWriteTimeout))
	w.WriteHeader(status)
	if _, werr := w.Write(body); werr != nil && s != nil && s.logger != nil {
		s.logger.Warn("downstream proxy JSON error write failed", "code", code, "status", status, "err", werr)
	}
}

func newRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
