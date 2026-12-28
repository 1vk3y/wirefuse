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

// RedactBytes applies a 5-layer redaction pass against raw upstream response
// bodies so compromised agents cannot extract injected secrets via debug
// echoes, error messages, or reflection endpoints:
//  1. Exact secret match
//  2. URL-encoded forms (query + path escape)
//  3. JSON-escaped form
//  4. Base64-encoded forms (standard, raw-standard, URL-safe)
//  5. Partial leaks (first 2/3 prefix, last 2/3 suffix, and masked first4***last4)
func RedactBytes(body []byte, secretValues []string) ([]byte, bool) {
	if len(body) == 0 || len(secretValues) == 0 {
		return body, false
	}
	targets, maskedRegexes := buildRedactionTargets(secretValues)
	if len(targets) == 0 && len(maskedRegexes) == 0 {
		return body, false
	}

	out := body
	changed := false
	marker := []byte(RedactedMarker)

	for _, t := range targets {
		if len(t) == 0 {
			continue
		}
		tb := []byte(t)
		if bytes.Contains(out, tb) {
			out = bytes.ReplaceAll(out, tb, marker)
			changed = true
		}
	}
	for _, re := range maskedRegexes {
		if re.Match(out) {
			out = re.ReplaceAll(out, marker)
			changed = true
		}
	}
	return out, changed
}

// RedactHeaders scrubs any echoed secret representations from HTTP response headers.
func RedactHeaders(h http.Header, secretValues []string) bool {
	if len(h) == 0 || len(secretValues) == 0 {
		return false
	}
	changed := false
	for k, vals := range h {
		for i, v := range vals {
			redacted, didChange := RedactBytes([]byte(v), secretValues)
			if didChange {
				h[k][i] = string(redacted)
				changed = true
			}
		}
	}
	return changed
}

func buildRedactionTargets(secretValues []string) ([]string, []*regexp.Regexp) {
	seen := make(map[string]struct{}, len(secretValues)*6)
	var targets []string
	var masked []*regexp.Regexp

	add := func(s string) {
		if len(s) < 6 {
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
		if len(sec) < 6 {
			continue
		}
		// Layer 1: Exact value
		add(sec)

		// Layer 2: URL-encoded forms
		add(url.QueryEscape(sec))
		add(url.PathEscape(sec))

		// Layer 3: JSON-escaped inner string
		if jb, err := json.Marshal(sec); err == nil && len(jb) >= 2 {
			add(string(jb[1 : len(jb)-1]))
		}

		// Layer 4: Base64 variants
		add(base64.StdEncoding.EncodeToString([]byte(sec)))
		add(base64.RawStdEncoding.EncodeToString([]byte(sec)))
		add(base64.URLEncoding.EncodeToString([]byte(sec)))

		// Layer 5: Prefix/suffix 2/3 substrings + masked first4...last4 pattern
		if len(sec) >= 12 {
			twoThirds := (len(sec) * 2) / 3
			if twoThirds >= 8 {
				add(sec[:twoThirds])
				add(sec[len(sec)-twoThirds:])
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
		return len(targets[i]) > len(targets[j])
	})
	return targets, masked
}
