package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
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

	"github.com/wirefuse/wirefuse/internal/audit"
	"github.com/wirefuse/wirefuse/internal/hitl"
	"github.com/wirefuse/wirefuse/internal/policy"
	"github.com/wirefuse/wirefuse/internal/secrets"
)

const RequestIDHeader = "X-WireFuse-Request-ID"

var (
	errBodyTooLarge = errors.New("proxy: body exceeds max_body_bytes limit")

	hopByHopHeaders = map[string]struct{}{
		"Connection":          {},
		"Keep-Alive":          {},
		"Proxy-Authenticate":  {},
		"Proxy-Authorization": {},
		"Proxy-Connection":    {},
		"Te":                  {},
		"Trailers":            {},
		"Transfer-Encoding":   {},
		"Upgrade":             {},
	}
)

// txContext tracks a single proxied request across parsing, evaluation, HITL,
// durable spend reservation, upstream dispatch, response decoding/redaction,
// and terminal audit logging so every exit path maintains ledger & audit invariants.
type txContext struct {
	srv       *Server
	w         http.ResponseWriter
	r         *http.Request
	requestID string
	target    string
	host      string
	port      int
	useTLS    bool
	maxBody   int64

	reqPath        string
	eval           *policy.EvalResult
	svcName        string
	intentHash     string
	payee          string
	currency       string
	amountMinor    *int64
	amountDisplay  string
	approvalID     string
	spendReserveID string
	dispatched     bool
}

func (s *Server) handlePipeline(w http.ResponseWriter, r *http.Request, target, host string, port int, useTLS bool) {
	maxBody := s.engine.Config().Defaults.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = policy.DefaultMaxBodyBytes
	}
	reqPath := r.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}

	tx := &txContext{
		srv:       s,
		w:         w,
		r:         r,
		requestID: newRequestID(),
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
		writeJSONError(w, status, code, msg, "")
		return
	}

	// Stage 2: Semantic policy evaluation & durable daily-spend reservation.
	if !tx.evaluatePolicy(rawBody) {
		return
	}

	// Reject compressed request bodies on services that inspect payload semantics
	// so compressed bodies cannot create upstream parser differentials.
	if tx.eval.Service != nil && tx.eval.Service.Extract != nil {
		if ce := strings.TrimSpace(r.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
			tx.releasePreDispatchSpend()
			_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), "UNSUPPORTED_REQUEST_ENCODING", http.StatusUnsupportedMediaType, false, "")
			w.Header().Set("X-WireFuse-Decision", "DENY")
			writeJSONError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_REQUEST_ENCODING", "compressed request bodies are not permitted on policy-inspected endpoints", tx.intentHash)
			return
		}
	}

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
	// precompiled 5-layer redaction, protocol-accurate headers, and terminal audit.
	tx.handleResponse(resp, redactor)
}

func (tx *txContext) evaluatePolicy(rawBody []byte) bool {
	eval := tx.srv.engine.EvaluateRequest(policy.EvalInput{
		RequestID: tx.requestID,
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
	if eval.Intent != nil {
		tx.intentHash = eval.Intent.IntentHash
		tx.payee = eval.Intent.Payee
		tx.currency = eval.Intent.Currency
		tx.amountMinor = eval.Intent.AmountMinor
		tx.amountDisplay = eval.Intent.AmountDisplay
	}
	tx.spendReserveID = eval.SpendReserveID

	if eval.Decision == policy.DecisionDeny {
		tx.releasePreDispatchSpend()
		status := http.StatusForbidden
		if eval.StateError {
			status = http.StatusServiceUnavailable
		}
		_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), eval.ReasonCode, status, false, "")
		tx.w.Header().Set("X-WireFuse-Decision", "DENY")
		writeJSONError(tx.w, status, eval.ReasonCode, eval.Message, tx.intentHash)
		return false
	}
	return true
}

func (tx *txContext) enforceHITL() bool {
	if tx.eval.Decision != policy.DecisionEscalate {
		return true
	}
	if tx.srv.gate == nil {
		tx.releasePreDispatchSpend()
		_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), "HITL_UNAVAILABLE", http.StatusServiceUnavailable, false, "")
		writeJSONError(tx.w, http.StatusServiceUnavailable, "HITL_UNAVAILABLE", "approval required but HITL gate is not configured (fail-closed)", tx.intentHash)
		return false
	}

	outcome := tx.srv.gate.Authorize(tx.r.Context(), hitl.Request{
		RequestID:     tx.requestID,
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
	})
	tx.approvalID = outcome.Ticket.ID

	if outcome.Pending {
		// Release pre-dispatch capacity until the retried call actually consumes its single-use grant.
		tx.releasePreDispatchSpend()
		if err := tx.recordAudit("REQUEST_ESCALATED", string(policy.DecisionEscalate), tx.eval.ReasonCode, http.StatusPreconditionRequired, false, ""); err != nil {
			tx.failAuditUnavailable(err)
			return false
		}
		tx.w.Header().Set("Content-Type", "application/json")
		tx.w.Header().Set("X-WireFuse-Decision", "ESCALATE")
		tx.w.WriteHeader(http.StatusPreconditionRequired)
		_ = json.NewEncoder(tx.w).Encode(map[string]any{
			"error":       "APPROVAL_REQUIRED",
			"status":      "pending",
			"request_id":  tx.requestID,
			"approval_id": outcome.Ticket.ID,
			"intent_hash": tx.intentHash,
			"expires_at":  outcome.Ticket.ExpiresAt,
			"message":     tx.eval.Message,
			"hint":        "Approve this exact intent and retry with identical payload (optionally passing X-WireFuse-Approval-ID).",
		})
		return false
	}

	if !outcome.Approved {
		tx.releasePreDispatchSpend()
		status := http.StatusForbidden
		code := "APPROVAL_DENIED"
		evType := "APPROVAL_DENIED"
		switch {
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
		}
		_ = tx.recordAudit(evType, string(policy.DecisionDeny), code, status, false, outcome.Ticket.DecisionNote)
		tx.w.Header().Set("X-WireFuse-Decision", "DENY")
		writeJSONError(tx.w, status, code, outcome.Err.Error(), tx.intentHash)
		return false
	}

	if err := tx.recordAudit("GRANT_CONSUMED", string(policy.DecisionAllow), "SINGLE_USE_GRANT_CONSUMED", 0, false, outcome.Ticket.DecisionNote); err != nil {
		tx.releasePreDispatchSpend()
		tx.failAuditUnavailable(err)
		return false
	}
	return true
}

func (tx *txContext) buildOutboundRequest(rawBody []byte) (*http.Request, *secrets.Redactor, bool) {
	scheme := "http"
	if tx.useTLS {
		scheme = "https"
	}
	// Never forward unvalidated RawPath; emit strictly validated canonical path.
	outURL := &url.URL{
		Scheme:   scheme,
		Host:     tx.target,
		Path:     tx.reqPath,
		RawQuery: tx.r.URL.RawQuery,
	}

	// Forward the exact canonicalized body inspected by the policy engine so
	// parser differentials (JSON duplicate/case keys, form ordering) cannot occur.
	outBody := rawBody
	if tx.eval.Service != nil && tx.eval.Service.Extract != nil && tx.eval.Intent != nil && len(tx.eval.Intent.CanonicalBody) > 0 {
		outBody = tx.eval.Intent.CanonicalBody
	}

	var extraInjected []string
	if tx.eval.Service != nil {
		if len(tx.eval.Service.Inject.Query) > 0 {
			q := outURL.Query()
			for k, tmpl := range tx.eval.Service.Inject.Query {
				val, used, serr := tx.srv.secrets.RenderTemplate(tmpl)
				if serr != nil {
					tx.releasePreDispatchSpend()
					tx.failSecretError(serr)
					return nil, nil, false
				}
				extraInjected = append(extraInjected, used...)
				q.Set(k, val)
			}
			outURL.RawQuery = q.Encode()
		}
		if tx.eval.Service.Inject.BodySubstitution && len(outBody) > 0 && secrets.ContainsPlaceholder(string(outBody)) {
			// Enforce per-service allowed_secrets scope to block cross-service secret exfiltration.
			allowed := tx.eval.Service.Inject.AllowedSecretSet()
			if len(allowed) == 0 {
				tx.releasePreDispatchSpend()
				tx.failSecretError(secrets.ErrSecretNotAllowed)
				return nil, nil, false
			}
			rendered, used, serr := tx.srv.secrets.RenderTemplateScoped(string(outBody), allowed)
			if serr != nil {
				tx.releasePreDispatchSpend()
				tx.failSecretError(serr)
				return nil, nil, false
			}
			extraInjected = append(extraInjected, used...)
			outBody = []byte(rendered)
		}
	}

	outReq, err := http.NewRequestWithContext(tx.r.Context(), tx.r.Method, outURL.String(), bytes.NewReader(outBody))
	if err != nil {
		tx.releasePreDispatchSpend()
		_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), "UPSTREAM_BUILD_ERROR", http.StatusBadGateway, false, "")
		writeJSONError(tx.w, http.StatusBadGateway, "UPSTREAM_BUILD_ERROR", err.Error(), tx.intentHash)
		return nil, nil, false
	}
	outReq.Host = canonicalHostHeader(scheme, tx.target)
	outReq.ContentLength = int64(len(outBody))

	copyForwardHeaders(tx.r.Header, outReq.Header)
	outReq.Header.Del(hitl.ApprovalHeader)
	outReq.Header.Del(RequestIDHeader)

	if tx.eval.Service != nil {
		for k, tmpl := range tx.eval.Service.Inject.Headers {
			val, used, serr := tx.srv.secrets.RenderTemplate(tmpl)
			if serr != nil {
				tx.releasePreDispatchSpend()
				tx.failSecretError(serr)
				return nil, nil, false
			}
			extraInjected = append(extraInjected, used...)
			outReq.Header.Set(k, val)
		}
	}

	// Reuse the Store's precompiled immutable Redactor (covers ALL loaded vault secrets).
	var redactor *secrets.Redactor
	if tx.srv.secrets != nil {
		redactor = tx.srv.secrets.Redactor()
	}
	if redactor == nil && len(extraInjected) > 0 {
		redactor = secrets.NewRedactor(extraInjected)
	}
	if !redactor.Empty() {
		// Explicitly negotiate uncompressed responses so 5-layer redaction inspects plaintext reliably.
		outReq.Header.Set("Accept-Encoding", "identity")
	}

	return outReq, redactor, true
}

func (tx *txContext) dispatchUpstream(outReq *http.Request) (*http.Response, bool) {
	// 1. Fail-closed pre-dispatch audit entry BEFORE sending money/side-effect upstream.
	if err := tx.recordAudit("REQUEST_DISPATCHING", string(policy.DecisionAllow), tx.eval.ReasonCode, 0, false, ""); err != nil {
		tx.releasePreDispatchSpend()
		tx.failAuditUnavailable(err)
		return nil, false
	}

	// 2. Durably mark spend reservation DISPATCHING before RoundTrip so any
	// post-send I/O ambiguity never erroneously refunds the 24h spend ledger.
	if tx.svcName != "" && tx.spendReserveID != "" {
		if err := tx.srv.engine.State().MarkDispatched(tx.svcName, tx.spendReserveID); err != nil {
			tx.releasePreDispatchSpend()
			_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), "STATE_PERSISTENCE_ERROR", http.StatusServiceUnavailable, false, err.Error())
			writeJSONError(tx.w, http.StatusServiceUnavailable, "STATE_PERSISTENCE_ERROR", "failed to persist dispatch ledger state (fail-closed)", tx.intentHash)
			return nil, false
		}
		tx.dispatched = true
	}

	// 3. Execute upstream call within an explicit end-to-end transaction timeout budget.
	upCtx, cancel := withMaxTimeout(outReq.Context(), tx.srv.upstreamTimeout)
	outReq = outReq.WithContext(upCtx)

	resp, err := tx.srv.upstream.RoundTrip(outReq)
	if err != nil {
		cancel()
		code := "UPSTREAM_OUTCOME_UNKNOWN"
		evType := "UPSTREAM_OUTCOME_UNKNOWN"
		status := http.StatusBadGateway
		if errors.Is(err, ErrPrivateIPBlocked) {
			code = "SSRF_BLOCKED"
			evType = "SSRF_BLOCKED"
			status = http.StatusForbidden
		}
		// Never blindly refund after entering DISPATCHING; mark UNKNOWN so 24h cap holds conservatively.
		if tx.svcName != "" && tx.spendReserveID != "" {
			if merr := tx.srv.engine.State().MarkUnknown(tx.svcName, tx.spendReserveID); merr != nil {
				tx.srv.logger.Error("failed to mark spend entry UNKNOWN", "request_id", tx.requestID, "err", merr)
			}
		}
		_ = tx.recordAudit(evType, "UNKNOWN", code, status, false, err.Error())
		writeJSONError(tx.w, status, code, err.Error(), tx.intentHash)
		return nil, false
	}

	// Attach cancel to resp.Body.Close so the timeout budget covers reading the response body too.
	resp.Body = &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancel}
	return resp, true
}

func (tx *txContext) handleResponse(resp *http.Response, redactor *secrets.Redactor) {
	// Mark spend ledger COMMITTED now that upstream returned an HTTP response.
	if tx.svcName != "" && tx.spendReserveID != "" {
		if err := tx.srv.engine.State().MarkCommitted(tx.svcName, tx.spendReserveID); err != nil {
			tx.srv.logger.Error("failed to mark spend entry COMMITTED", "request_id", tx.requestID, "err", err)
		}
	}

	isBodyless := tx.r.Method == http.MethodHead ||
		resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified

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
			writeJSONError(tx.w, http.StatusBadGateway, code, msg, tx.intentHash)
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
			writeJSONError(tx.w, http.StatusBadGateway, code, msg, tx.intentHash)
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

	copyResponseHeaders(outHeaders, tx.w.Header(), isBodyless, decodedModified || bodyRedacted)
	if !isBodyless {
		tx.w.Header().Set("Content-Length", strconv.Itoa(len(redactedBody)))
	}
	tx.w.Header().Set("X-WireFuse-Decision", "ALLOW")
	if wasRedacted {
		tx.w.Header().Set("X-WireFuse-Redacted", "true")
	}

	if err := tx.recordAudit("REQUEST_ALLOWED", string(policy.DecisionAllow), tx.eval.ReasonCode, resp.StatusCode, wasRedacted, ""); err != nil {
		// Upstream already executed; emit audit failure error rather than silently returning un-audited traffic.
		tx.failAuditUnavailable(err)
		return
	}

	tx.w.WriteHeader(resp.StatusCode)
	if !isBodyless && len(redactedBody) > 0 {
		_, _ = tx.w.Write(redactedBody)
	}
}

// decodeResponseBodyStrict is WireFuse's single authoritative response decoding
// layer when secret redaction is active. It decodes single-layer gzip or
// deflate under maxBytes and fails closed on unsupported encodings (br, zstd,
// stacked encodings) or malformed/oversized compressed payloads so secrets can
// never slip through opaque compressed bytes.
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
		fr := flate.NewReader(bytes.NewReader(raw))
		defer func() { _ = fr.Close() }()
		decoded, err := readCappedBody(fr, maxBytes)
		if err != nil {
			return nil, false, err
		}
		return decoded, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported Content-Encoding %q (fail-closed for secret redaction)", tokens[0])
	}
}

func (tx *txContext) releasePreDispatchSpend() {
	if tx.dispatched || tx.svcName == "" || tx.spendReserveID == "" {
		return
	}
	if err := tx.srv.engine.State().ReleaseSpend(tx.svcName, tx.spendReserveID); err != nil {
		tx.srv.logger.Error("failed to release pre-dispatch spend reservation", "request_id", tx.requestID, "err", err)
	}
	tx.spendReserveID = ""
}

func (tx *txContext) failSecretError(err error) {
	status := http.StatusBadGateway
	code := "SECRET_UNAVAILABLE"
	if errors.Is(err, secrets.ErrSecretNotAllowed) {
		status = http.StatusForbidden
		code = "SECRET_SCOPE_DENIED"
	}
	_ = tx.recordAudit("REQUEST_DENIED", string(policy.DecisionDeny), code, status, false, err.Error())
	tx.w.Header().Set("X-WireFuse-Decision", "DENY")
	writeJSONError(tx.w, status, code, err.Error(), tx.intentHash)
}

func (tx *txContext) failAuditUnavailable(err error) {
	tx.srv.logger.Error("audit log write failed (fail-closed)", "request_id", tx.requestID, "err", err)
	tx.w.Header().Set("X-WireFuse-Decision", "DENY")
	writeJSONError(tx.w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE", "audit chain persistence failed (fail-closed)", tx.intentHash)
}

func (tx *txContext) recordAudit(evType, decision, reason string, httpStatus int, redacted bool, note string) error {
	if tx.srv.audit == nil {
		return nil
	}
	_, err := tx.srv.audit.Record(audit.Event{
		RequestID:      tx.requestID,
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
	})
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

func writeJSONError(w http.ResponseWriter, status int, code, msg, intentHash string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	resp := map[string]any{
		"error":   code,
		"message": msg,
	}
	if intentHash != "" {
		resp["intent_hash"] = intentHash
	}
	_ = json.NewEncoder(w).Encode(resp)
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
