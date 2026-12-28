package proxy

import (
	"bytes"
	"compress/gzip"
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

var hopByHopHeaders = map[string]struct{}{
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

func (s *Server) handlePipeline(w http.ResponseWriter, r *http.Request, target, host string, port int, useTLS bool) {
	maxBody := s.engine.Config().Defaults.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = policy.DefaultMaxBodyBytes
	}

	reqPath := r.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}

	// Stage 1: Materialize capped request body for semantic inspection + hashing.
	rawBody, err := readCappedBody(r.Body, maxBody)
	if err != nil {
		s.recordAudit(audit.Event{
			EventType:  "REQUEST_DENIED",
			Method:     r.Method,
			Host:       target,
			Path:       reqPath,
			Decision:   string(policy.DecisionDeny),
			Reason:     "REQUEST_TOO_LARGE",
			HTTPStatus: http.StatusRequestEntityTooLarge,
		})
		writeJSONError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "request body exceeds WireFuse max_body_bytes limit", "")
		return
	}

	// Stage 2: Semantic policy evaluation & atomic daily-spend reservation.
	eval := s.engine.Evaluate(r.Method, host, port, reqPath, r.URL.RawQuery, rawBody)

	var svcName string
	if eval.Service != nil {
		svcName = eval.Service.Name
	}
	var intentHash, payee, currency, amountDisplay string
	var amountMinor *int64
	if eval.Intent != nil {
		intentHash = eval.Intent.IntentHash
		payee = eval.Intent.Payee
		currency = eval.Intent.Currency
		amountMinor = eval.Intent.AmountMinor
		amountDisplay = eval.Intent.AmountDisplay
	}

	releaseSpend := func() {
		if svcName != "" && eval.SpendReserveID != "" {
			s.engine.State().ReleaseSpend(svcName, eval.SpendReserveID)
			eval.SpendReserveID = ""
		}
	}

	if eval.Decision == policy.DecisionDeny {
		releaseSpend()
		s.recordAudit(audit.Event{
			EventType:   "REQUEST_DENIED",
			Service:     svcName,
			Method:      r.Method,
			Host:        target,
			Path:        reqPath,
			IntentHash:  intentHash,
			AmountMinor: amountMinor,
			Payee:       payee,
			Currency:    currency,
			Decision:    string(policy.DecisionDeny),
			Reason:      eval.ReasonCode,
			HTTPStatus:  http.StatusForbidden,
		})
		w.Header().Set("X-WireFuse-Decision", "DENY")
		writeJSONError(w, http.StatusForbidden, eval.ReasonCode, eval.Message, intentHash)
		return
	}

	// Stage 3: Per-intent single-use HITL approval gate.
	var approvalID string
	if eval.Decision == policy.DecisionEscalate {
		if s.gate == nil {
			releaseSpend()
			s.recordAudit(audit.Event{
				EventType:   "REQUEST_DENIED",
				Service:     svcName,
				Method:      r.Method,
				Host:        target,
				Path:        reqPath,
				IntentHash:  intentHash,
				AmountMinor: amountMinor,
				Payee:       payee,
				Currency:    currency,
				Decision:    string(policy.DecisionDeny),
				Reason:      "HITL_UNAVAILABLE",
				HTTPStatus:  http.StatusServiceUnavailable,
			})
			writeJSONError(w, http.StatusServiceUnavailable, "HITL_UNAVAILABLE", "approval required but HITL gate is not configured (fail-closed)", intentHash)
			return
		}

		outcome := s.gate.Authorize(r.Context(), hitl.Request{
			Service:       svcName,
			Method:        r.Method,
			Host:          target,
			Path:          reqPath,
			IntentHash:    intentHash,
			AmountMinor:   amountMinor,
			AmountDisplay: amountDisplay,
			Payee:         payee,
			Currency:      currency,
			Reason:        eval.Message,
			ApprovalID:    strings.TrimSpace(r.Header.Get(hitl.ApprovalHeader)),
		})
		approvalID = outcome.Ticket.ID

		if outcome.Pending {
			// Release daily-spend reservation until the retried call actually
			// consumes its single-use grant, avoiding double counting.
			releaseSpend()
			s.recordAudit(audit.Event{
				EventType:   "REQUEST_ESCALATED",
				Service:     svcName,
				Method:      r.Method,
				Host:        target,
				Path:        reqPath,
				IntentHash:  intentHash,
				AmountMinor: amountMinor,
				Payee:       payee,
				Currency:    currency,
				Decision:    string(policy.DecisionEscalate),
				Reason:      eval.ReasonCode,
				HTTPStatus:  http.StatusPreconditionRequired,
				ApprovalID:  approvalID,
			})
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-WireFuse-Decision", "ESCALATE")
			w.WriteHeader(http.StatusPreconditionRequired)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":       "APPROVAL_REQUIRED",
				"status":      "pending",
				"approval_id": outcome.Ticket.ID,
				"intent_hash": intentHash,
				"expires_at":  outcome.Ticket.ExpiresAt,
				"message":     eval.Message,
				"hint":        "Approve this exact intent and retry with identical payload (optionally passing X-WireFuse-Approval-ID).",
			})
			return
		}

		if !outcome.Approved {
			releaseSpend()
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
			s.recordAudit(audit.Event{
				EventType:   evType,
				Service:     svcName,
				Method:      r.Method,
				Host:        target,
				Path:        reqPath,
				IntentHash:  intentHash,
				AmountMinor: amountMinor,
				Payee:       payee,
				Currency:    currency,
				Decision:    string(policy.DecisionDeny),
				Reason:      code,
				HTTPStatus:  status,
				ApprovalID:  approvalID,
			})
			w.Header().Set("X-WireFuse-Decision", "DENY")
			writeJSONError(w, status, code, outcome.Err.Error(), intentHash)
			return
		}

		s.recordAudit(audit.Event{
			EventType:   "GRANT_CONSUMED",
			Service:     svcName,
			Method:      r.Method,
			Host:        target,
			Path:        reqPath,
			IntentHash:  intentHash,
			AmountMinor: amountMinor,
			Payee:       payee,
			Currency:    currency,
			Decision:    string(policy.DecisionAllow),
			Reason:      "SINGLE_USE_GRANT_CONSUMED",
			ApprovalID:  approvalID,
		})
	}

	// Stage 4: Build outbound request + Zero-Secret credential injection.
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	outURL := &url.URL{
		Scheme:   scheme,
		Host:     target,
		Path:     reqPath,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	outBody := rawBody
	var injectedSecrets []string

	if eval.Service != nil {
		if len(eval.Service.Inject.Query) > 0 {
			q := outURL.Query()
			for k, tmpl := range eval.Service.Inject.Query {
				val, used, serr := s.secrets.RenderTemplate(tmpl)
				if serr != nil {
					releaseSpend()
					s.failSecretError(w, svcName, r.Method, target, reqPath, intentHash, serr)
					return
				}
				injectedSecrets = append(injectedSecrets, used...)
				q.Set(k, val)
			}
			outURL.RawQuery = q.Encode()
		}
		if eval.Service.Inject.BodySubstitution && len(outBody) > 0 && secrets.ContainsPlaceholder(string(outBody)) {
			rendered, used, serr := s.secrets.RenderTemplate(string(outBody))
			if serr != nil {
				releaseSpend()
				s.failSecretError(w, svcName, r.Method, target, reqPath, intentHash, serr)
				return
			}
			injectedSecrets = append(injectedSecrets, used...)
			outBody = []byte(rendered)
		}
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), bytes.NewReader(outBody))
	if err != nil {
		releaseSpend()
		writeJSONError(w, http.StatusBadGateway, "UPSTREAM_BUILD_ERROR", err.Error(), intentHash)
		return
	}
	outReq.Host = canonicalHostHeader(scheme, target)
	outReq.ContentLength = int64(len(outBody))

	copyForwardHeaders(r.Header, outReq.Header)
	// Strip WireFuse internal header so it never leaks upstream.
	outReq.Header.Del(hitl.ApprovalHeader)

	// Render any explicit service-level header injections and placeholder headers.
	if eval.Service != nil {
		for k, tmpl := range eval.Service.Inject.Headers {
			val, used, serr := s.secrets.RenderTemplate(tmpl)
			if serr != nil {
				releaseSpend()
				s.failSecretError(w, svcName, r.Method, target, reqPath, intentHash, serr)
				return
			}
			injectedSecrets = append(injectedSecrets, used...)
			outReq.Header.Set(k, val)
		}
	}

	// Defense-in-depth: also scrub ALL loaded secrets so an upstream cannot echo
	// any vault secret back to an untrusted agent.
	redactPool := append([]string(nil), injectedSecrets...)
	if s.secrets != nil {
		redactPool = append(redactPool, s.secrets.AllValues()...)
	}
	if len(redactPool) > 0 {
		// Force uncompressed responses when secrets are in scope so 5-layer
		// redaction inspects plaintext reliably.
		outReq.Header.Del("Accept-Encoding")
	}

	// Stage 5: Dispatch upstream through SSRF-guarded transport.
	resp, err := s.upstream.RoundTrip(outReq)
	if err != nil {
		releaseSpend()
		code := "UPSTREAM_ERROR"
		status := http.StatusBadGateway
		if errors.Is(err, ErrPrivateIPBlocked) {
			code = "SSRF_BLOCKED"
			status = http.StatusForbidden
		}
		s.recordAudit(audit.Event{
			EventType:   "UPSTREAM_ERROR",
			Service:     svcName,
			Method:      r.Method,
			Host:        target,
			Path:        reqPath,
			IntentHash:  intentHash,
			AmountMinor: amountMinor,
			Payee:       payee,
			Currency:    currency,
			Decision:    "ERROR",
			Reason:      code,
			HTTPStatus:  status,
			ApprovalID:  approvalID,
		})
		writeJSONError(w, status, code, err.Error(), intentHash)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// Stage 6: Read upstream response (decompressing gzip if forced), apply
	// 5-layer secret redaction to headers and body, and record audit chain.
	respBody, err := readCappedBody(resp.Body, maxBody)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "RESPONSE_TOO_LARGE", "upstream response exceeds WireFuse max_body_bytes", intentHash)
		return
	}

	outHeaders := resp.Header.Clone()
	if strings.EqualFold(outHeaders.Get("Content-Encoding"), "gzip") && len(redactPool) > 0 {
		if gr, gerr := gzip.NewReader(bytes.NewReader(respBody)); gerr == nil {
			if decoded, derr := readCappedBody(gr, maxBody); derr == nil {
				respBody = decoded
				outHeaders.Del("Content-Encoding")
			}
			_ = gr.Close()
		}
	}

	headerRedacted := secrets.RedactHeaders(outHeaders, redactPool)
	redactedBody, bodyRedacted := secrets.RedactBytes(respBody, redactPool)
	wasRedacted := headerRedacted || bodyRedacted

	for k, vv := range outHeaders {
		if _, hop := hopByHopHeaders[http.CanonicalHeaderKey(k)]; hop {
			continue
		}
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(redactedBody)))
	w.Header().Set("X-WireFuse-Decision", "ALLOW")
	if wasRedacted {
		w.Header().Set("X-WireFuse-Redacted", "true")
	}

	s.recordAudit(audit.Event{
		EventType:      "REQUEST_ALLOWED",
		Service:        svcName,
		Method:         r.Method,
		Host:           target,
		Path:           reqPath,
		IntentHash:     intentHash,
		AmountMinor:    amountMinor,
		Payee:          payee,
		Currency:       currency,
		Decision:       string(policy.DecisionAllow),
		Reason:         eval.ReasonCode,
		HTTPStatus:     resp.StatusCode,
		ApprovalID:     approvalID,
		SecretRedacted: wasRedacted,
	})

	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(redactedBody)
}

func (s *Server) failSecretError(w http.ResponseWriter, svcName, method, target, reqPath, intentHash string, err error) {
	s.recordAudit(audit.Event{
		EventType:  "REQUEST_DENIED",
		Service:    svcName,
		Method:     method,
		Host:       target,
		Path:       reqPath,
		IntentHash: intentHash,
		Decision:   string(policy.DecisionDeny),
		Reason:     "SECRET_UNAVAILABLE",
		HTTPStatus: http.StatusBadGateway,
	})
	writeJSONError(w, http.StatusBadGateway, "SECRET_UNAVAILABLE", err.Error(), intentHash)
}

func (s *Server) recordAudit(ev audit.Event) {
	if s.audit == nil {
		return
	}
	if _, err := s.audit.Record(ev); err != nil {
		s.logger.Error("audit log write failed", "err", err)
	}
}

func readCappedBody(rc io.ReadCloser, maxBytes int64) ([]byte, error) {
	if rc == nil {
		return nil, nil
	}
	lr := io.LimitReader(rc, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("body exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func copyForwardHeaders(src, dst http.Header) {
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[ck]; hop {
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
