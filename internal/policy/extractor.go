package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
)

const maxJSONDepth = 64

// ExtractedIntent captures the financial/business fields parsed from a request
// together with the canonicalized request body (so the proxy forwards the exact
// unambiguous representation that WireFuse inspected).
type ExtractedIntent struct {
	AmountMinor      *int64
	AmountDisplay    string
	Payee            string
	Currency         string
	GraphQLOperation string
	GraphQLType      string
	IntentHash       string
	CanonicalBody    []byte
}

// ValidateAndNormalizePath strictly validates an HTTP request path (and its
// optional escaped RawPath) against traversal and parser-differential attacks
// (.., ., //, \, NUL, %2f, %5c, %2e, %00).
func ValidateAndNormalizePath(reqPath, rawPath string) (string, error) {
	if reqPath == "" {
		reqPath = "/"
	}
	if !strings.HasPrefix(reqPath, "/") {
		return "", fmt.Errorf("policy: request path %q must start with '/'", reqPath)
	}
	for _, r := range reqPath {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "", fmt.Errorf("policy: illegal control or backslash character in path %q", reqPath)
		}
	}
	if strings.Contains(reqPath, "//") {
		return "", fmt.Errorf("policy: ambiguous double-slash in path %q", reqPath)
	}
	for _, seg := range strings.Split(reqPath, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("policy: dot-segment traversal rejected in path %q", reqPath)
		}
	}
	if rawPath != "" {
		lowerRaw := strings.ToLower(rawPath)
		for _, forbidden := range []string{"%2f", "%5c", "%2e", "%00", "..", "//", `\`} {
			if strings.Contains(lowerRaw, forbidden) {
				return "", fmt.Errorf("policy: encoded traversal or ambiguous sequence %q rejected in raw path", forbidden)
			}
		}
	}
	return reqPath, nil
}

// ExtractAndHash parses the payload once in strict mode, extracts financial
// fields (if cfg != nil), produces a canonical body, and computes a
// deterministic SHA-256 intent hash over the entire canonicalized request.
func ExtractAndHash(method, host, path, rawQuery string, body []byte, cfg *ExtractConfig) (*ExtractedIntent, error) {
	return ExtractAndHashForAgent("", method, host, path, rawQuery, body, cfg)
}

// ExtractAndHashForAgent behaves like ExtractAndHash while cryptographically
// binding the authenticated agentID into IntentHash whenever agentID != "" so
// one agent can never hijack or consume another agent's single-use approval.
// When agentID == "", IntentHash is byte-for-byte identical to v0.1/v0.2.
func ExtractAndHashForAgent(agentID, method, host, path, rawQuery string, body []byte, cfg *ExtractConfig) (*ExtractedIntent, error) {
	canonQuery := rawQuery
	var parsedQuery url.Values
	if rawQuery != "" {
		vals, err := url.ParseQuery(rawQuery)
		if err != nil {
			return nil, fmt.Errorf("policy: parse query for intent hash: %w", err)
		}
		parsedQuery = vals
		// Encode sorts keys deterministically while preserving value order for
		// repeated parameters (e.g. steps=pack&steps=label).
		canonQuery = vals.Encode()
	}

	out := &ExtractedIntent{}
	var canonBody []byte
	var err error

	if cfg == nil {
		canonBody = body
	} else {
		switch cfg.Format {
		case "json":
			canonBody, err = extractStrictJSON(body, parsedQuery, cfg, out)
		case "form":
			canonBody, err = extractStrictForm(body, parsedQuery, cfg, out)
		case "graphql":
			canonBody, err = extractStrictGraphQL(body, parsedQuery, cfg, out)
		default:
			err = fmt.Errorf("policy: unsupported extract format %q", cfg.Format)
		}
		if err != nil {
			return nil, err
		}
	}

	out.CanonicalBody = canonBody
	out.IntentHash = hashCanonicalRequestForAgent(agentID, method, host, path, canonQuery, canonBody)
	return out, nil
}

// ComputeIntentHash produces sha256(method \0 host \0 path \0 canonQuery \0 canonBody).
func ComputeIntentHash(method, host, path, rawQuery, format string, body []byte) (string, error) {
	canonQuery := rawQuery
	if rawQuery != "" {
		vals, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "", fmt.Errorf("policy: parse query for intent hash: %w", err)
		}
		canonQuery = vals.Encode()
	}

	canonBody, err := CanonicalizeBody(format, body)
	if err != nil {
		return "", err
	}
	return hashCanonicalRequest(method, host, path, canonQuery, canonBody), nil
}

func hashCanonicalRequest(method, host, path, canonQuery string, canonBody []byte) string {
	return hashCanonicalRequestForAgent("", method, host, path, canonQuery, canonBody)
}

func hashCanonicalRequestForAgent(agentID, method, host, path, canonQuery string, canonBody []byte) string {
	h := sha256.New()
	if agentID != "" {
		h.Write([]byte("agent"))
		h.Write([]byte{0})
		h.Write([]byte(agentID))
		h.Write([]byte{0})
	}
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(host))))
	h.Write([]byte{0})
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write([]byte(canonQuery))
	h.Write([]byte{0})
	h.Write(canonBody)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// CanonicalizeBody strictly parses and normalizes JSON/GraphQL (rejecting
// duplicate or case-conflicting object keys and trailing garbage) or
// application/x-www-form-urlencoded payloads before hashing.
func CanonicalizeBody(format string, body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	switch format {
	case "json", "graphql":
		_, canon, err := strictParseJSON(trimmed)
		return canon, err
	case "form":
		vals, err := url.ParseQuery(string(trimmed))
		if err != nil {
			return nil, fmt.Errorf("policy: invalid form body: %w", err)
		}
		return []byte(vals.Encode()), nil
	default:
		return body, nil
	}
}

func extractStrictJSON(body []byte, query url.Values, cfg *ExtractConfig, out *ExtractedIntent) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("policy: empty JSON body")
	}
	root, canon, err := strictParseJSON(trimmed)
	if err != nil {
		return nil, err
	}
	if err := rejectQueryFieldConflicts(query, cfg); err != nil {
		return nil, err
	}

	if cfg.Currency != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Currency); ok && rawVal != nil {
			s, err := strictStringField("currency", rawVal)
			if err != nil {
				return nil, err
			}
			out.Currency = strings.ToUpper(s)
		}
	}
	if out.Currency == "" && cfg.CurrencyDefault != "" {
		out.Currency = cfg.CurrencyDefault
	}

	if cfg.Amount != "" {
		rawVal, ok := resolveJSONPath(root, cfg.Amount)
		if ok && rawVal != nil {
			minor, err := parseAmountValue(rawVal, cfg.AmountScale)
			if err != nil {
				return nil, fmt.Errorf("policy: invalid amount at %q: %w", cfg.Amount, err)
			}
			out.AmountMinor = &minor
			out.AmountDisplay = FormatAmountDisplay(minor, cfg.AmountScale, cfg.MinorUnitDigits)
		}
	}

	if cfg.Payee != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Payee); ok && rawVal != nil {
			s, err := strictStringField("payee", rawVal)
			if err != nil {
				return nil, err
			}
			out.Payee = s
		}
	}
	return canon, nil
}

func extractStrictForm(body []byte, query url.Values, cfg *ExtractConfig, out *ExtractedIntent) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	vals, err := url.ParseQuery(string(trimmed))
	if err != nil {
		return nil, fmt.Errorf("policy: parse form body: %w", err)
	}
	if err := rejectQueryFieldConflicts(query, cfg); err != nil {
		return nil, err
	}

	if cfg.Currency != "" {
		if len(vals[cfg.Currency]) > 1 {
			return nil, fmt.Errorf("policy: duplicate form field %q (parameter pollution rejected)", cfg.Currency)
		}
		if rawCur := vals.Get(cfg.Currency); rawCur != "" {
			s, err := validateCleanString("currency", rawCur)
			if err != nil {
				return nil, err
			}
			out.Currency = strings.ToUpper(s)
		}
	}
	if out.Currency == "" && cfg.CurrencyDefault != "" {
		out.Currency = cfg.CurrencyDefault
	}

	if cfg.Amount != "" {
		if len(vals[cfg.Amount]) > 1 {
			return nil, fmt.Errorf("policy: duplicate form field %q (parameter pollution rejected)", cfg.Amount)
		}
		if rawStr := strings.TrimSpace(vals.Get(cfg.Amount)); rawStr != "" {
			minor, _, err := parseDecimalToMinor(rawStr, cfg.AmountScale)
			if err != nil {
				return nil, fmt.Errorf("policy: invalid form amount %q: %w", cfg.Amount, err)
			}
			out.AmountMinor = &minor
			out.AmountDisplay = FormatAmountDisplay(minor, cfg.AmountScale, cfg.MinorUnitDigits)
		}
	}

	if cfg.Payee != "" {
		if len(vals[cfg.Payee]) > 1 {
			return nil, fmt.Errorf("policy: duplicate form field %q (parameter pollution rejected)", cfg.Payee)
		}
		if rawPayee := vals.Get(cfg.Payee); rawPayee != "" {
			s, err := validateCleanString("payee", rawPayee)
			if err != nil {
				return nil, err
			}
			out.Payee = s
		}
	}

	// Produce deterministic canonical form encoding (keys sorted, multi-value
	// order preserved so ordered business fields retain upstream semantics).
	return []byte(vals.Encode()), nil
}

// rejectQueryFieldConflicts fails closed if the URL query string also passes a
// financial field inspected from the request body (preventing query-vs-body
// parser differentials on upstream servers that merge both).
func rejectQueryFieldConflicts(query url.Values, cfg *ExtractConfig) error {
	if len(query) == 0 || cfg == nil {
		return nil
	}
	fields := []string{cfg.Amount, cfg.Payee, cfg.Currency}
	for _, f := range fields {
		if f == "" {
			continue
		}
		for qk := range query {
			if strings.EqualFold(qk, f) {
				return fmt.Errorf("policy: conflicting query parameter %q not allowed alongside body extraction", qk)
			}
		}
	}
	return nil
}

// strictParseJSON decodes JSON via streaming tokens, rejecting duplicate keys,
// case-conflicting keys (e.g. "amount" and "Amount" in the same object),
// excessive nesting depth, and trailing non-whitespace data. Returns both the
// parsed Go structure and deterministic canonical JSON bytes.
func strictParseJSON(trimmed []byte) (any, []byte, error) {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	val, err := parseJSONValue(dec, 0)
	if err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, nil, errors.New("policy: trailing data after JSON root value")
		}
		return nil, nil, fmt.Errorf("policy: trailing invalid JSON data: %w", err)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(val); err != nil {
		return nil, nil, fmt.Errorf("policy: canonicalize JSON: %w", err)
	}
	canon := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return val, canon, nil
}

func parseJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("policy: JSON nesting exceeds maximum depth %d", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("policy: invalid JSON body: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		seenFold := make(map[string]string)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("policy: invalid JSON object key: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("policy: expected JSON string key, got %T", keyTok)
			}
			fold := strings.ToLower(key)
			if prev, dup := seenFold[fold]; dup {
				return nil, fmt.Errorf("policy: duplicate or case-conflicting JSON key %q (conflicts with %q)", key, prev)
			}
			seenFold[fold] = key

			v, err := parseJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("policy: unterminated JSON object: %w", err)
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return nil, fmt.Errorf("policy: expected '}', got %v", endTok)
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			v, err := parseJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("policy: unterminated JSON array: %w", err)
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return nil, fmt.Errorf("policy: expected ']', got %v", endTok)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("policy: unexpected JSON delimiter %q", delim)
	}
}

func resolveJSONPath(root any, path string) (any, bool) {
	curr := root
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			continue
		}
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		curr = next
	}
	return curr, true
}

func strictStringField(fieldName string, v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("policy: %s field must be a JSON string, got %T", fieldName, v)
	}
	return validateCleanString(fieldName, s)
}

func validateCleanString(fieldName, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("policy: %s field contains illegal control character", fieldName)
		}
	}
	return s, nil
}

func parseAmountValue(v any, scale int64) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		minor, _, err := parseDecimalToMinor(x.String(), scale)
		return minor, err
	case string:
		minor, _, err := parseDecimalToMinor(x, scale)
		return minor, err
	default:
		return 0, fmt.Errorf("unsupported amount type %T", v)
	}
}

// parseDecimalToMinor parses a non-negative decimal string using exact integer
// arithmetic (zero float64 rounding error) multiplied by scale.
func parseDecimalToMinor(raw string, scale int64) (int64, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, "", errors.New("empty amount")
	}
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return 0, "", fmt.Errorf("signed amount %q not allowed", raw)
	}
	if strings.ContainsAny(s, "eE") {
		return 0, "", fmt.Errorf("scientific notation %q not allowed", raw)
	}

	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, "", fmt.Errorf("malformed decimal %q", raw)
	}
	wholeStr := parts[0]
	fracStr := ""
	if len(parts) == 2 {
		fracStr = parts[1]
	}
	if wholeStr == "" && fracStr == "" {
		return 0, "", fmt.Errorf("malformed decimal %q", raw)
	}
	if wholeStr == "" {
		wholeStr = "0"
	}
	for _, ch := range wholeStr {
		if ch < '0' || ch > '9' {
			return 0, "", fmt.Errorf("non-digit in amount %q", raw)
		}
	}
	for _, ch := range fracStr {
		if ch < '0' || ch > '9' {
			return 0, "", fmt.Errorf("non-digit in fractional amount %q", raw)
		}
	}

	whole, err := strconv.ParseInt(wholeStr, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("amount overflow %q: %w", raw, err)
	}
	if whole > math.MaxInt64/scale {
		return 0, "", fmt.Errorf("scaled amount overflow %q", raw)
	}
	total := whole * scale

	if fracStr != "" {
		scaleDigits, pow10 := exactPowerOfTen(scale)
		if !pow10 {
			return 0, "", fmt.Errorf("fractional amount %q requires power-of-10 amount_scale, got %d", raw, scale)
		}
		fracStr = strings.TrimRight(fracStr, "0")
		if len(fracStr) > scaleDigits {
			return 0, "", fmt.Errorf("amount %q exceeds precision of scale %d", raw, scale)
		}
		if fracStr != "" {
			padded := fracStr + strings.Repeat("0", scaleDigits-len(fracStr))
			fracVal, err := strconv.ParseInt(padded, 10, 64)
			if err != nil {
				return 0, "", fmt.Errorf("parse fraction %q: %w", raw, err)
			}
			if total > math.MaxInt64-fracVal {
				return 0, "", fmt.Errorf("scaled amount overflow %q", raw)
			}
			total += fracVal
		}
	}

	return total, FormatMinor(total, scale), nil
}

func exactPowerOfTen(n int64) (int, bool) {
	if n < 1 {
		return 0, false
	}
	digits := 0
	for n > 1 {
		if n%10 != 0 {
			return 0, false
		}
		n /= 10
		digits++
	}
	return digits, true
}

func pow10Int64(digits int) int64 {
	res := int64(1)
	for i := 0; i < digits; i++ {
		res *= 10
	}
	return res
}

// FormatAmountDisplay formats an amount for human approval cards, separating
// payload input scale from human-readable decimal display precision when
// minorDigits is explicitly specified (e.g. Stripe cents with amount_scale=1
// and minor_unit_digits=2 renders "800.00 (80000 minor)").
func FormatAmountDisplay(minor, scale int64, minorDigits *int) string {
	if minorDigits != nil {
		d := *minorDigits
		if d <= 0 {
			return strconv.FormatInt(minor, 10)
		}
		div := pow10Int64(d)
		formatted := FormatMinor(minor, div)
		if scale == 1 {
			return fmt.Sprintf("%s (%d minor)", formatted, minor)
		}
		return formatted
	}
	return FormatMinor(minor, scale)
}

// FormatMinor formats minor units cleanly according to scale.
func FormatMinor(minor, scale int64) string {
	if scale <= 1 {
		return strconv.FormatInt(minor, 10)
	}
	digits, ok := exactPowerOfTen(scale)
	if !ok {
		return fmt.Sprintf("%d (scale=%d)", minor, scale)
	}
	whole := minor / scale
	frac := minor % scale
	if frac < 0 {
		frac = -frac
	}
	return fmt.Sprintf("%d.%0*d", whole, digits, frac)
}
