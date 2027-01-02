package signing

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

// RequestSigner dynamically signs an outbound HTTP request strictly AFTER
// canonical body stabilization, HITL single-use approval, and credential
// injection. Implementations return any resolved secret values that MUST be
// registered with WireFuse's 5-layer response redactor.
type RequestSigner interface {
	SignRequest(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error)
}

// RequestSignerFunc adapts a plain signing function into a RequestSigner.
type RequestSignerFunc func(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error)

// IsNilSigner reports whether s is either an untyped nil interface or a
// typed-nil RequestSigner implementation (e.g. RequestSignerFunc(nil),
// (*SignerRegistry)(nil), or a nil custom pointer).
func IsNilSigner(s RequestSigner) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Slice, reflect.Map, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

func (f RequestSignerFunc) SignRequest(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error) {
	if f == nil {
		return nil, errors.New("signing: nil RequestSignerFunc")
	}
	return f(req, body, cfg, store, now)
}

// SignerRegistry dispatches services[].sign.type values to registered
// RequestSigner implementations. Custom or enterprise signers (e.g. HSM/SM2
// or proprietary banking protocols) can register additional sign types without
// altering the proxy pipeline.
type SignerRegistry struct {
	mu      sync.RWMutex
	signers map[string]RequestSigner
}

var _ RequestSigner = (*SignerRegistry)(nil)

// NewRegistry returns a new SignerRegistry pre-populated with WireFuse's
// built-in pure-stdlib "hmac" and "aws_sigv4" signers.
func NewRegistry() *SignerRegistry {
	r := &SignerRegistry{
		signers: make(map[string]RequestSigner, 2),
	}
	r.signers["hmac"] = RequestSignerFunc(signGenericHMAC)
	r.signers["aws_sigv4"] = RequestSignerFunc(signAWSSigV4)
	return r
}

// Register binds signType (case-insensitive) to signer. Safe on zero-value
// SignerRegistry instances; rejects untyped and typed-nil signers.
func (r *SignerRegistry) Register(signType string, signer RequestSigner) error {
	if r == nil {
		return errors.New("signing: nil SignerRegistry")
	}
	key := strings.ToLower(strings.TrimSpace(signType))
	if key == "" {
		return errors.New("signing: sign type cannot be empty")
	}
	if IsNilSigner(signer) {
		return fmt.Errorf("signing: nil signer for type %q", key)
	}
	r.mu.Lock()
	if r.signers == nil {
		r.signers = make(map[string]RequestSigner)
	}
	r.signers[key] = signer
	r.mu.Unlock()
	return nil
}

// SignRequest validates common fail-closed preconditions and delegates to the
// registered signer matching cfg.Type.
func (r *SignerRegistry) SignRequest(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error) {
	if r == nil {
		return nil, errors.New("signing: nil SignerRegistry")
	}
	if cfg == nil {
		return nil, nil
	}
	if req == nil || req.URL == nil {
		return nil, errors.New("signing: request or URL is nil")
	}
	if store == nil {
		return nil, errors.New("signing: secret store is nil (fail-closed)")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	key := strings.ToLower(strings.TrimSpace(cfg.Type))
	r.mu.RLock()
	signer := r.signers[key]
	r.mu.RUnlock()
	if IsNilSigner(signer) {
		return nil, fmt.Errorf("signing: unsupported sign.type %q", cfg.Type)
	}
	return signer.SignRequest(req, body, cfg, store, now)
}

var defaultSigner = NewRegistry()

// DefaultSigner returns the built-in pure-stdlib RequestSigner supporting
// generic "hmac" and "aws_sigv4".
func DefaultSigner() RequestSigner {
	return defaultSigner
}

// SignRequest computes and attaches a dynamic cryptographic request signature
// (generic HMAC or AWS SigV4) to req using secrets resolved strictly inside
// WireFuse. Returns the list of secret values resolved (for response redaction).
//
// Callers MUST invoke SignRequest strictly AFTER policy evaluation, canonical
// body stabilization, HITL single-use approval, and credential injection.
func SignRequest(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error) {
	return defaultSigner.SignRequest(req, body, cfg, store, now)
}

func signGenericHMAC(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error) {
	secretVal, ok := store.Resolve(cfg.Secret)
	if !ok || secretVal == "" {
		return nil, fmt.Errorf("signing: missing HMAC signing secret %q", cfg.Secret)
	}

	usedTokens, err := policy.ParseSignTemplateTokens(cfg.PayloadTemplate)
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	if usedTokens["nonce"] && cfg.NonceHeader == "" {
		return nil, errors.New("signing: payload_template references {{nonce}} without sign.nonce_header")
	}

	tsStr := formatTimestamp(now, cfg.TimestampFormat)
	if cfg.TimestampHeader != "" {
		req.Header.Set(cfg.TimestampHeader, tsStr)
	}

	// Strip any agent-supplied signature header before signing.
	if cfg.Header != "" {
		req.Header.Del(cfg.Header)
	}

	// Only parse and rebuild URL query parameters when signing actually modifies
	// query parameters (query_param or timestamp_query_param). Always check
	// url.ParseQuery errors explicitly instead of calling URL.Query() so raw
	// semicolons or malformed escapes are NEVER silently dropped (fixes V030-P1-06).
	if cfg.QueryParam != "" || cfg.TimestampQueryParam != "" {
		q, qerr := url.ParseQuery(req.URL.RawQuery)
		if qerr != nil {
			return nil, fmt.Errorf("signing: cannot safely rewrite query string for HMAC signing: %w", qerr)
		}
		if cfg.QueryParam != "" {
			q.Del(cfg.QueryParam)
		}
		if cfg.TimestampQueryParam != "" {
			q.Set(cfg.TimestampQueryParam, tsStr)
		}
		req.URL.RawQuery = q.Encode()
		req.URL.ForceQuery = false
	}

	nonceStr := ""
	if cfg.NonceHeader != "" || usedTokens["nonce"] {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, fmt.Errorf("signing: generate nonce: %w", err)
		}
		nonceStr = hex.EncodeToString(buf[:])
		if cfg.NonceHeader != "" {
			req.Header.Set(cfg.NonceHeader, nonceStr)
		}
	}

	reqPath := req.URL.Path
	if reqPath == "" {
		reqPath = "/"
	}
	escapedPath := req.URL.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	rawQuery := req.URL.RawQuery
	requestURI := escapedPath
	if req.URL.ForceQuery || rawQuery != "" {
		requestURI = escapedPath + "?" + rawQuery
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	// Distinct path template semantics (fixes V030-P2-01):
	//   - {{path}}         : decoded URL path
	//   - {{escaped_path}} : wire-encoded EscapedPath()
	//   - {{request_uri}}  : exact HTTP request-line target (EscapedPath + optional ?RawQuery)
	//   - {{path_and_query}}: wire-encoded request target matching http.Request.Write
	tokens := map[string]string{
		"timestamp":      tsStr,
		"nonce":          nonceStr,
		"method":         strings.ToUpper(req.Method),
		"host":           host,
		"path":           reqPath,
		"escaped_path":   escapedPath,
		"query":          rawQuery,
		"path_and_query": requestURI,
		"request_uri":    requestURI,
		"body":           string(body),
		"body_sha256":    sha256Hex(body),
	}

	payload, err := renderTemplateSinglePass(cfg.PayloadTemplate, tokens)
	if err != nil {
		return nil, err
	}

	var macFn func() hash.Hash
	switch cfg.Algorithm {
	case "", "sha256":
		macFn = sha256.New
	case "sha512":
		macFn = sha512.New
	default:
		return nil, fmt.Errorf("signing: unsupported HMAC algorithm %q", cfg.Algorithm)
	}

	mac := hmac.New(macFn, []byte(secretVal))
	_, _ = mac.Write([]byte(payload))
	sum := mac.Sum(nil)

	var sig string
	switch cfg.Encoding {
	case "", "hex":
		sig = hex.EncodeToString(sum)
	case "base64":
		sig = base64.StdEncoding.EncodeToString(sum)
	default:
		return nil, fmt.Errorf("signing: unsupported HMAC encoding %q", cfg.Encoding)
	}

	if cfg.Header != "" {
		req.Header.Set(cfg.Header, cfg.HeaderPrefix+sig)
	} else if cfg.QueryParam != "" {
		// Append signature at the END of the exact signed query string (required
		// by Binance/Bybit-style exchange verifiers that strip trailing &signature=).
		pair := url.QueryEscape(cfg.QueryParam) + "=" + url.QueryEscape(sig)
		req.URL.ForceQuery = false
		if rawQuery == "" {
			req.URL.RawQuery = pair
		} else {
			req.URL.RawQuery = rawQuery + "&" + pair
		}
	}

	return []string{secretVal}, nil
}

// renderTemplateSinglePass substitutes {{token}} placeholders in one linear
// pass so dynamic values (such as {{body}} containing literal "{{timestamp}}")
// are never recursively re-expanded.
func renderTemplateSinglePass(tmpl string, tokens map[string]string) (string, error) {
	var b strings.Builder
	b.Grow(len(tmpl))
	rest := tmpl
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			b.WriteString(rest)
			return b.String(), nil
		}
		b.WriteString(rest[:start])
		rest = rest[start+2:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return "", errors.New("signing: unclosed '{{' in payload_template")
		}
		key := strings.TrimSpace(rest[:end])
		val, ok := tokens[key]
		if !ok {
			return "", fmt.Errorf("signing: unknown payload_template token {{%s}}", key)
		}
		b.WriteString(val)
		rest = rest[end+2:]
	}
}

func formatTimestamp(now time.Time, format string) string {
	switch format {
	case "unix_ms":
		return strconv.FormatInt(now.UnixMilli(), 10)
	case "rfc3339":
		return now.UTC().Format(time.RFC3339)
	default:
		return strconv.FormatInt(now.Unix(), 10)
	}
}

// signAWSSigV4 signs req according to the AWS Signature Version 4 specification
// (AWS4-HMAC-SHA256) using pure Go standard library crypto primitives.
func signAWSSigV4(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error) {
	accessKey, ok := store.Resolve(cfg.AccessKeySecret)
	if !ok || accessKey == "" {
		return nil, fmt.Errorf("signing: missing AWS access key secret %q", cfg.AccessKeySecret)
	}
	secretKey, ok := store.Resolve(cfg.SecretKeySecret)
	if !ok || secretKey == "" {
		return nil, fmt.Errorf("signing: missing AWS secret key secret %q", cfg.SecretKeySecret)
	}
	usedSecrets := []string{accessKey, secretKey}

	var sessionToken string
	if cfg.SessionTokenSecret != "" {
		st, ok := store.Resolve(cfg.SessionTokenSecret)
		if !ok || st == "" {
			return nil, fmt.Errorf("signing: missing AWS session token secret %q", cfg.SessionTokenSecret)
		}
		sessionToken = st
		usedSecrets = append(usedSecrets, sessionToken)
	}

	// Strip and reconstruct ONLY the SigV4 authentication/timing headers owned
	// by WireFuse (Authorization, X-Amz-Date, X-Amz-Content-Sha256,
	// X-Amz-Security-Token). Application-level X-Amz-* metadata headers (such as
	// X-Amz-Meta-*, X-Amz-Acl, X-Amz-Target, X-Amz-Storage-Class) are preserved
	// and included in SignedHeaders (V030-P3-04).
	req.Header.Del("Authorization")
	req.Header.Del("X-Amz-Date")
	req.Header.Del("X-Amz-Content-Sha256")
	req.Header.Del("X-Amz-Security-Token")

	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := amzDate[:8]
	payloadHash := sha256Hex(body)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host = strings.TrimSpace(host)

	canonicalURI := awsCanonicalURI(req.URL.Path, cfg.Service)
	canonicalQuery, err := awsCanonicalQueryString(req.URL.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("signing: parse AWS query string: %w", err)
	}
	canonicalHeaders, signedHeaders := awsCanonicalHeaders(host, req.Header)

	canonicalRequest := strings.Join([]string{
		strings.ToUpper(req.Method),
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, cfg.Region, cfg.Service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := awsDeriveSigningKey(secretKey, dateStamp, cfg.Region, cfg.Service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)

	return usedSecrets, nil
}

func awsCanonicalURI(reqPath, service string) string {
	if reqPath == "" {
		return "/"
	}
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	doubleEncode := !strings.EqualFold(service, "s3") && !strings.EqualFold(service, "s3-object-lambda")
	segs := strings.Split(reqPath, "/")
	for i, seg := range segs {
		enc := awsURIEncode(seg, false)
		if doubleEncode {
			enc = awsURIEncode(enc, false)
		}
		segs[i] = enc
	}
	return strings.Join(segs, "/")
}

func awsCanonicalQueryString(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", err
	}
	type kv struct{ k, v string }
	var pairs []kv
	for k, vv := range vals {
		ek := awsURIEncode(k, true)
		if len(vv) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, v := range vv {
			pairs = append(pairs, kv{k: ek, v: awsURIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&"), nil
}

func awsCanonicalHeaders(host string, headers http.Header) (canonicalHeaders, signedHeaders string) {
	collected := make(map[string][]string)
	collected["host"] = []string{collapseSpaces(host)}

	for k, vv := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		// Deterministically sign host, content-type, and all x-amz-* headers.
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			for _, v := range vv {
				collected[lk] = append(collected[lk], collapseSpaces(v))
			}
		}
	}

	keys := make([]string, 0, len(collected))
	for k := range collected {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(strings.Join(collected[k], ","))
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(keys, ";")
}

func collapseSpaces(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(s[i])
	}
	return b.String()
}

// awsURIEncode implements strict RFC 3986 percent-encoding required by AWS SigV4:
// A-Z a-z 0-9 - _ . ~ are left unencoded; '/' is preserved only when encodeSlash is false.
func awsURIEncode(s string, encodeSlash bool) string {
	const hexChars = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (!encodeSlash && c == '/') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0F])
		}
	}
	return b.String()
}

func awsDeriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
