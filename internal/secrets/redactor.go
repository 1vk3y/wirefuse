package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// RedactedMarker replaces any upstream-echoed secret value before data returns
// to the untrusted agent.
const RedactedMarker = "[REDACTED_BY_WIREFUSE]"

var (
	redactedMarkerBytes = []byte(RedactedMarker)
	percentHexRE        = regexp.MustCompile(`%[0-9A-F]{2}`)
)

// Redactor holds precompiled immutable secret matching targets and regexes so
// response headers and bodies can be scrubbed with minimal per-request
// allocations.
type Redactor struct {
	rawValues []string
	rawSet    map[string]struct{}
	targets   [][]byte
	masked    []*regexp.Regexp
}

// NewRedactor precompiles a 5-layer immutable Redactor for secretValues:
//  1. Exact secret match
//  2. URL-encoded forms (query + path escape, upper & lowercase hex)
//  3. JSON-escaped forms (HTML-escaped, unescaped, and forward-slash `\/`)
//  4. Base64-encoded forms (standard, raw-standard, URL-safe, raw-URL-safe)
//  5. Partial leaks (first 2/3 prefix, last 2/3 suffix, and masked first4***last4)
func NewRedactor(secretValues []string) *Redactor {
	rawSet := make(map[string]struct{}, len(secretValues))
	rawValues := make([]string, 0, len(secretValues))
	for _, s := range secretValues {
		if s == "" {
			continue
		}
		if _, dup := rawSet[s]; dup {
			continue
		}
		rawSet[s] = struct{}{}
		rawValues = append(rawValues, s)
	}
	targets, masked := buildRedactionTargets(rawValues)
	tb := make([][]byte, len(targets))
	for i, s := range targets {
		tb[i] = []byte(s)
	}
	return &Redactor{
		rawValues: rawValues,
		rawSet:    rawSet,
		targets:   tb,
		masked:    masked,
	}
}

// WithExtra returns a Redactor covering both r's base secrets and any newly
// introduced dynamic secrets in extra (such as ephemeral signing material
// returned by a custom RequestSigner), without mutating r (fixes V040-P1-07).
// When extra contains no secrets outside r's precompiled set, r is returned
// directly with zero allocations.
func (r *Redactor) WithExtra(extra []string) *Redactor {
	if len(extra) == 0 {
		return r
	}
	if r == nil || len(r.rawValues) == 0 {
		return NewRedactor(extra)
	}
	var added []string
	var addedSet map[string]struct{}
	for _, s := range extra {
		if s == "" {
			continue
		}
		if _, ok := r.rawSet[s]; ok {
			continue
		}
		if addedSet == nil {
			addedSet = make(map[string]struct{}, len(extra))
		}
		if _, dup := addedSet[s]; dup {
			continue
		}
		addedSet[s] = struct{}{}
		added = append(added, s)
	}
	if len(added) == 0 {
		return r
	}
	merged := make([]string, 0, len(r.rawValues)+len(added))
	merged = append(merged, r.rawValues...)
	merged = append(merged, added...)
	return NewRedactor(merged)
}

// Empty reports whether the redactor has no secrets configured.
func (r *Redactor) Empty() bool {
	return r == nil || (len(r.targets) == 0 && len(r.masked) == 0)
}

// RedactBytes scrubs any echoed secret representations from body.
func (r *Redactor) RedactBytes(body []byte) ([]byte, bool) {
	if len(body) == 0 || r.Empty() {
		return body, false
	}

	out := body
	changed := false

	for _, tb := range r.targets {
		if len(tb) == 0 {
			continue
		}
		if bytes.Contains(out, tb) {
			out = bytes.ReplaceAll(out, tb, redactedMarkerBytes)
			changed = true
		}
	}
	for _, re := range r.masked {
		if re.Match(out) {
			out = re.ReplaceAll(out, redactedMarkerBytes)
			changed = true
		}
	}
	return out, changed
}

// RedactHeaders scrubs any echoed secret representations from HTTP response headers.
func (r *Redactor) RedactHeaders(h http.Header) bool {
	if len(h) == 0 || r.Empty() {
		return false
	}
	changed := false
	for k, vals := range h {
		for i, v := range vals {
			redacted, didChange := r.RedactBytes([]byte(v))
			if didChange {
				h[k][i] = string(redacted)
				changed = true
			}
		}
	}
	return changed
}

// RedactBytes applies a 5-layer redaction pass against raw upstream response
// bodies. For hot paths, prefer reusing a precompiled *Redactor from Store.
func RedactBytes(body []byte, secretValues []string) ([]byte, bool) {
	if len(body) == 0 || len(secretValues) == 0 {
		return body, false
	}
	return NewRedactor(secretValues).RedactBytes(body)
}

// RedactHeaders scrubs any echoed secret representations from HTTP response headers.
func RedactHeaders(h http.Header, secretValues []string) bool {
	if len(h) == 0 || len(secretValues) == 0 {
		return false
	}
	return NewRedactor(secretValues).RedactHeaders(h)
}

func buildRedactionTargets(secretValues []string) ([]string, []*regexp.Regexp) {
	seen := make(map[string]struct{}, len(secretValues)*10)
	var targets []string
	var masked []*regexp.Regexp

	add := func(s string, minLen int) {
		if len(s) < minLen {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		targets = append(targets, s)
	}

	for _, sec := range secretValues {
		sec = strings.TrimSpace(sec)
		if len(sec) < 4 {
			continue
		}
		// Layer 1: Exact value
		add(sec, 4)

		// Layer 2: URL-encoded forms (both uppercase %2F and lowercase %2f)
		qe := url.QueryEscape(sec)
		add(qe, 6)
		add(lowercasePercentHex(qe), 6)
		pe := url.PathEscape(sec)
		add(pe, 6)
		add(lowercasePercentHex(pe), 6)

		// Layer 3: JSON-escaped inner strings (HTML-escaped, unescaped, and `\/`)
		if jb, err := json.Marshal(sec); err == nil && len(jb) >= 2 {
			inner := string(jb[1 : len(jb)-1])
			add(inner, 6)
			add(strings.ReplaceAll(inner, "/", `\/`), 6)
		}
		if rawJSON := marshalJSONNoHTML(sec); len(rawJSON) >= 2 {
			inner := rawJSON[1 : len(rawJSON)-1]
			add(inner, 6)
			add(strings.ReplaceAll(inner, "/", `\/`), 6)
		}

		// Layer 4: Base64 variants (standard, raw-standard, URL-safe, raw-URL-safe)
		add(base64.StdEncoding.EncodeToString([]byte(sec)), 6)
		add(base64.RawStdEncoding.EncodeToString([]byte(sec)), 6)
		add(base64.URLEncoding.EncodeToString([]byte(sec)), 6)
		add(base64.RawURLEncoding.EncodeToString([]byte(sec)), 6)

		// Layer 5: Prefix/suffix 2/3 substrings + masked first4...last4 pattern
		if len(sec) >= 12 {
			twoThirds := (len(sec) * 2) / 3
			if twoThirds >= 8 {
				add(sec[:twoThirds], 8)
				add(sec[len(sec)-twoThirds:], 8)
			}
			prefix := regexp.QuoteMeta(sec[:4])
			suffix := regexp.QuoteMeta(sec[len(sec)-4:])
			pattern := prefix + `[.*xX•_*-]{2,32}` + suffix
			if re, err := regexp.Compile(pattern); err == nil {
				masked = append(masked, re)
			}
		}
	}

	// Longest first so exact full tokens are replaced before partial prefixes.
	sort.Slice(targets, func(i, j int) bool {
		if len(targets[i]) != len(targets[j]) {
			return len(targets[i]) > len(targets[j])
		}
		return targets[i] < targets[j]
	})
	return targets, masked
}

func lowercasePercentHex(s string) string {
	return percentHexRE.ReplaceAllStringFunc(s, strings.ToLower)
}

func marshalJSONNoHTML(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	return strings.TrimRight(buf.String(), "\n")
}
