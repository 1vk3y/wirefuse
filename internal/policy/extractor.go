package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// ExtractedIntent captures the financial/business fields parsed from a request.
type ExtractedIntent struct {
	AmountMinor   *int64
	AmountDisplay string
	Payee         string
	Currency      string
	IntentHash    string
}

// ExtractAndHash extracts financial fields (if cfg != nil) and computes a
// deterministic SHA-256 intent hash over the entire canonicalized request.
// Any single-cent amount change, payee change, query tweak, or method/path
// change alters IntentHash.
func ExtractAndHash(method, host, path, rawQuery string, body []byte, cfg *ExtractConfig) (*ExtractedIntent, error) {
	format := ""
	if cfg != nil {
		format = cfg.Format
	}
	intentHash, err := ComputeIntentHash(method, host, path, rawQuery, format, body)
	if err != nil {
		return nil, err
	}
	out := &ExtractedIntent{IntentHash: intentHash}
	if cfg == nil {
		return out, nil
	}

	switch cfg.Format {
	case "json":
		if err := extractFromJSON(body, cfg, out); err != nil {
			return nil, err
		}
	case "form":
		if err := extractFromForm(body, cfg, out); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("policy: unsupported extract format %q", cfg.Format)
	}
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
		for k := range vals {
			sort.Strings(vals[k])
		}
		canonQuery = vals.Encode()
	}

	canonBody, err := CanonicalizeBody(format, body)
	if err != nil {
		return "", err
	}

	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(host))))
	h.Write([]byte{0})
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write([]byte(canonQuery))
	h.Write([]byte{0})
	h.Write(canonBody)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// CanonicalizeBody normalizes JSON (sorted keys, stripped whitespace) or
// application/x-www-form-urlencoded payloads before hashing.
func CanonicalizeBody(format string, body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	switch format {
	case "json":
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("policy: invalid JSON body: %w", err)
		}
		// Reject trailing garbage after the root JSON value (smuggling guard).
		var extra any
		if err := dec.Decode(&extra); err == nil {
			return nil, errors.New("policy: trailing data after JSON root value")
		}
		canon, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("policy: canonicalize JSON: %w", err)
		}
		return canon, nil
	case "form":
		vals, err := url.ParseQuery(string(trimmed))
		if err != nil {
			return nil, fmt.Errorf("policy: invalid form body: %w", err)
		}
		for k := range vals {
			sort.Strings(vals[k])
		}
		return []byte(vals.Encode()), nil
	default:
		return body, nil
	}
}

func extractFromJSON(body []byte, cfg *ExtractConfig, out *ExtractedIntent) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return errors.New("policy: empty JSON body")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("policy: decode JSON body: %w", err)
	}
	if cfg.Amount != "" {
		rawVal, ok := resolveJSONPath(root, cfg.Amount)
		if ok && rawVal != nil {
			minor, disp, err := parseAmountValue(rawVal, cfg.AmountScale)
			if err != nil {
				return fmt.Errorf("policy: invalid amount at %q: %w", cfg.Amount, err)
			}
			out.AmountMinor = &minor
			out.AmountDisplay = disp
		}
	}
	if cfg.Payee != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Payee); ok && rawVal != nil {
			out.Payee = scalarToString(rawVal)
		}
	}
	if cfg.Currency != "" {
		if rawVal, ok := resolveJSONPath(root, cfg.Currency); ok && rawVal != nil {
			out.Currency = strings.ToUpper(strings.TrimSpace(scalarToString(rawVal)))
		}
	}
	return nil
}

func extractFromForm(body []byte, cfg *ExtractConfig, out *ExtractedIntent) error {
	vals, err := url.ParseQuery(string(bytes.TrimSpace(body)))
	if err != nil {
		return fmt.Errorf("policy: parse form body: %w", err)
	}
	if cfg.Amount != "" {
		// Reject duplicate amount parameters (HTTP Parameter Pollution guard!).
		if len(vals[cfg.Amount]) > 1 {
			return fmt.Errorf("policy: duplicate form field %q (parameter pollution rejected)", cfg.Amount)
		}
		if rawStr := strings.TrimSpace(vals.Get(cfg.Amount)); rawStr != "" {
			minor, disp, err := parseDecimalToMinor(rawStr, cfg.AmountScale)
			if err != nil {
				return fmt.Errorf("policy: invalid form amount %q: %w", cfg.Amount, err)
			}
			out.AmountMinor = &minor
			out.AmountDisplay = disp
		}
	}
	if cfg.Payee != "" {
		if len(vals[cfg.Payee]) > 1 {
			return fmt.Errorf("policy: duplicate form field %q (parameter pollution rejected)", cfg.Payee)
		}
		out.Payee = strings.TrimSpace(vals.Get(cfg.Payee))
	}
	if cfg.Currency != "" {
		out.Currency = strings.ToUpper(strings.TrimSpace(vals.Get(cfg.Currency)))
	}
	return nil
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

func scalarToString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}

func parseAmountValue(v any, scale int64) (int64, string, error) {
	switch x := v.(type) {
	case json.Number:
		return parseDecimalToMinor(x.String(), scale)
	case string:
		return parseDecimalToMinor(x, scale)
	default:
		return 0, "", fmt.Errorf("unsupported amount type %T", v)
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
		// Determine exact base-10 fractional digits supported by scale.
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
