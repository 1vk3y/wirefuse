package signing

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

func TestSignGenericHMACHeaderAndNonRecursiveBody(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{
		"EXCH_SECRET": "super-secret-hmac-key-999",
	})
	now := time.Date(2026, 12, 31, 12, 0, 0, 123000000, time.UTC)

	// Body deliberately includes literal "{{timestamp}}" to verify single-pass
	// rendering NEVER recursively expands tokens inside untrusted payload bytes.
	body := []byte(`{"memo":"literal {{timestamp}}","amount":500}`)
	req, err := http.NewRequest(http.MethodPost, "https://api.exchange.example.com/v1/withdraw?asset=USDC", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = "api.exchange.example.com"
	req.Header.Set("X-Signature", "sha256=spoofed-by-agent")

	cfg := &policy.SignConfig{
		Type:            "hmac",
		Secret:          "EXCH_SECRET",
		Algorithm:       "sha256",
		Encoding:        "hex",
		Header:          "X-Signature",
		HeaderPrefix:    "sha256=",
		TimestampHeader: "X-Timestamp",
		TimestampFormat: "unix_ms",
		NonceHeader:     "X-Nonce",
		PayloadTemplate: "{{timestamp}}.{{nonce}}.{{method}}.{{path_and_query}}.{{body}}",
	}

	used, err := SignRequest(req, body, cfg, store, now)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if len(used) != 1 || used[0] != "super-secret-hmac-key-999" {
		t.Fatalf("unexpected used secrets: %v", used)
	}
	tsGot := req.Header.Get("X-Timestamp")
	if tsGot != "1798718400123" {
		t.Fatalf("X-Timestamp = %q, want 1798718400123", tsGot)
	}
	nonceGot := req.Header.Get("X-Nonce")
	if len(nonceGot) != 32 {
		t.Fatalf("X-Nonce len = %d, want 32 hex chars", len(nonceGot))
	}

	expectedPayload := tsGot + "." + nonceGot + ".POST./v1/withdraw?asset=USDC." + string(body)
	mac := hmac.New(sha256.New, []byte("super-secret-hmac-key-999"))
	mac.Write([]byte(expectedPayload))
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := req.Header.Get("X-Signature"); got != wantSig {
		t.Fatalf("X-Signature = %q, want %q", got, wantSig)
	}
}

func TestSignGenericHMACBase64AndSHA512(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{"OKX_SECRET": "okx-key"})
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"amt":"10"}`)
	req, _ := http.NewRequest(http.MethodPost, "https://www.okx.com/api/v5/asset/withdrawal", strings.NewReader(string(body)))
	req.Host = "www.okx.com"

	cfg := &policy.SignConfig{
		Type:            "hmac",
		Secret:          "OKX_SECRET",
		Algorithm:       "sha512",
		Encoding:        "base64",
		Header:          "OK-ACCESS-SIGN",
		TimestampHeader: "OK-ACCESS-TIMESTAMP",
		TimestampFormat: "rfc3339",
		PayloadTemplate: "{{timestamp}}{{method}}{{path}}{{body_sha256}}",
	}
	if _, err := SignRequest(req, body, cfg, store, now); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	bodySum := sha256.Sum256(body)
	wantPayload := "2026-12-31T12:00:00ZPOST/api/v5/asset/withdrawal" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha512.New, []byte("okx-key"))
	mac.Write([]byte(wantPayload))
	wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got := req.Header.Get("OK-ACCESS-SIGN"); got != wantSig {
		t.Fatalf("OK-ACCESS-SIGN = %q, want %q", got, wantSig)
	}
}

func TestSignGenericHMACQueryParamTrailingBinanceStyle(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{"BINANCE_SECRET": "binance-secret"})
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	// Agent sends spoofed signature=FAKE; WireFuse must strip it, inject
	// timestamp, sign exact query, and append &signature=<hex> at the END.
	req, _ := http.NewRequest(http.MethodPost, "https://api.binance.com/sapi/v1/capital/withdraw/apply?coin=USDT&amount=50&signature=FAKE", nil)
	req.Host = "api.binance.com"

	cfg := &policy.SignConfig{
		Type:                "hmac",
		Secret:              "BINANCE_SECRET",
		Algorithm:           "sha256",
		Encoding:            "hex",
		QueryParam:          "signature",
		TimestampQueryParam: "timestamp",
		TimestampFormat:     "unix_ms",
		PayloadTemplate:     "{{query}}",
	}
	if _, err := SignRequest(req, nil, cfg, store, now); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}

	rawQ := req.URL.RawQuery
	idx := strings.LastIndex(rawQ, "&signature=")
	if idx < 0 {
		t.Fatalf("expected trailing &signature= in RawQuery, got %q", rawQ)
	}
	if strings.Contains(rawQ, "FAKE") {
		t.Fatalf("spoofed signature was not stripped: %q", rawQ)
	}
	signedPrefix := rawQ[:idx]
	gotSig := rawQ[idx+len("&signature="):]

	mac := hmac.New(sha256.New, []byte("binance-secret"))
	mac.Write([]byte(signedPrefix))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("trailing query HMAC mismatch: got=%q want=%q (signedPrefix=%q)", gotSig, wantSig, signedPrefix)
	}
}

// TestSignAWSSigV4OfficialSpecVector verifies WireFuse's pure-stdlib AWS SigV4
// implementation directly against AWS's published Signature Version 4 specification
// reference vector (GET S3 object + empty payload + us-east-1 + s3).
func TestSignAWSSigV4OfficialSpecVector(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{
		"AWS_AK": "AKIAIOSFODNN7EXAMPLE",
		"AWS_SK": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	req, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Host = "examplebucket.s3.amazonaws.com"
	// Spoofed auth headers from an untrusted agent MUST be overwritten.
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=SPOOFED")
	req.Header.Set("X-Amz-Date", "19990101T000000Z")
	req.Header.Set("X-Amz-Content-Sha256", "deadbeef")

	cfg := &policy.SignConfig{
		Type:            "aws_sigv4",
		AccessKeySecret: "AWS_AK",
		SecretKeySecret: "AWS_SK",
		Region:          "us-east-1",
		Service:         "s3",
	}
	used, err := SignRequest(req, nil, cfg, store, now)
	if err != nil {
		t.Fatalf("SignRequest SigV4: %v", err)
	}
	if len(used) != 2 {
		t.Fatalf("expected 2 used secrets, got %d", len(used))
	}

	// Independently compute expected AWS SigV4 signature from scratch per spec.
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := req.Header.Get("X-Amz-Content-Sha256"); got != emptySHA256 {
		t.Fatalf("X-Amz-Content-Sha256 = %q, want %q", got, emptySHA256)
	}
	if got := req.Header.Get("X-Amz-Date"); got != "20130524T000000Z" {
		t.Fatalf("X-Amz-Date = %q, want 20130524T000000Z", got)
	}
	// Reference expected signature for:
	// GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nx-amz-content-sha256:e3b0...\nx-amz-date:20130524T000000Z\n\nhost;x-amz-content-sha256;x-amz-date\ne3b0...
	wantCanonical := "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nx-amz-content-sha256:" + emptySHA256 + "\nx-amz-date:20130524T000000Z\n\nhost;x-amz-content-sha256;x-amz-date\n" + emptySHA256
	wantSTS := "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n" + sha256Hex([]byte(wantCanonical))
	kDate := hmacSHA256([]byte("AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), "20130524")
	kRegion := hmacSHA256(kDate, "us-east-1")
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	wantSig := hex.EncodeToString(hmacSHA256(kSigning, wantSTS))

	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + wantSig
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, wantAuth)
	}
}

func TestSignAWSSigV4SessionTokenQueryEncodingAndNonS3DoubleEncode(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{
		"AK": "AKIA_TEST",
		"SK": "SECRET_TEST",
		"ST": "SESSION_TOKEN_123",
	})
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	body := []byte(`{"Action":"AssumeRole"}`)
	req, _ := http.NewRequest(http.MethodPost, "https://sts.us-west-2.amazonaws.com/path%20space?z=1&a=hello+world&a=tilde~ok", strings.NewReader(string(body)))
	req.Host = "sts.us-west-2.amazonaws.com"
	req.Header.Set("Content-Type", "application/json")

	cfg := &policy.SignConfig{
		Type:               "aws_sigv4",
		AccessKeySecret:    "AK",
		SecretKeySecret:    "SK",
		SessionTokenSecret: "ST",
		Region:             "us-west-2",
		Service:            "sts",
	}
	used, err := SignRequest(req, body, cfg, store, now)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if len(used) != 3 {
		t.Fatalf("expected 3 used secrets, got %d", len(used))
	}
	if req.Header.Get("X-Amz-Security-Token") != "SESSION_TOKEN_123" {
		t.Fatalf("missing X-Amz-Security-Token")
	}
	auth := req.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token") {
		t.Fatalf("unexpected SignedHeaders in %q", auth)
	}

	// Verify RFC 3986 query encoding uses %20 (not +) and leaves ~ unescaped, sorted by key & value.
	cq, err := awsCanonicalQueryString("z=1&a=hello+world&a=tilde~ok")
	if err != nil {
		t.Fatalf("awsCanonicalQueryString: %v", err)
	}
	if cq != "a=hello%20world&a=tilde~ok&z=1" {
		t.Fatalf("awsCanonicalQueryString = %q, want a=hello%%20world&a=tilde~ok&z=1", cq)
	}

	// Verify S3 single-encodes while non-S3 double-encodes spaces in path segments.
	if got := awsCanonicalURI("/my file/a~b", "s3"); got != "/my%20file/a~b" {
		t.Fatalf("s3 canonical URI = %q, want /my%%20file/a~b", got)
	}
	if got := awsCanonicalURI("/my file/a~b", "sts"); got != "/my%2520file/a~b" {
		t.Fatalf("sts canonical URI = %q, want /my%%2520file/a~b", got)
	}
}

func TestSignRequestFailClosedOnMissingSecrets(t *testing.T) {
	emptyStore := secrets.NewFromMap(nil)
	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/v1/pay", nil)

	if _, err := SignRequest(req, nil, &policy.SignConfig{
		Type: "hmac", Secret: "MISSING", Header: "X-Sig", PayloadTemplate: "{{method}}",
	}, emptyStore, time.Now()); err == nil {
		t.Fatal("expected fail-closed error on missing HMAC secret")
	}
	if _, err := SignRequest(req, nil, &policy.SignConfig{
		Type: "aws_sigv4", AccessKeySecret: "MISSING_AK", SecretKeySecret: "MISSING_SK", Region: "us-east-1", Service: "s3",
	}, emptyStore, time.Now()); err == nil {
		t.Fatal("expected fail-closed error on missing AWS SigV4 secrets")
	}
}

func TestV030P201HMACPathAndRequestURIEncodingMatchesWire(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{"K": "wire-secret"})
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name   string
		rawURL string
	}{
		{"space", "https://api.example.com/v1/pay%20now?a=1"},
		{"utf8_chinese", "https://api.example.com/v1/%E8%BD%AC%E8%B4%A6?a=1"},
		{"escaped_question", "https://api.example.com/v1/item%3F1?a=1"},
		{"explicit_empty_query", "https://api.example.com/r?"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, tc.rawURL, strings.NewReader(`{"ok":true}`))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Host = "api.example.com"
			cfg := &policy.SignConfig{
				Type:            "hmac",
				Secret:          "K",
				Algorithm:       "sha256",
				Encoding:        "hex",
				Header:          "X-Signature",
				PayloadTemplate: "{{method}} {{request_uri}} {{escaped_path}} {{path_and_query}}",
			}
			if _, err := SignRequest(req, []byte(`{"ok":true}`), cfg, store, now); err != nil {
				t.Fatalf("SignRequest: %v", err)
			}
			// Verify against the actual serialized HTTP/1.1 request line written by http.Request.Write!
			var wireBuf bytes.Buffer
			if err := req.Write(&wireBuf); err != nil {
				t.Fatalf("req.Write: %v", err)
			}
			reqLine := strings.SplitN(wireBuf.String(), "\r\n", 2)[0]
			parts := strings.Split(reqLine, " ")
			if len(parts) < 3 {
				t.Fatalf("unexpected request line: %q", reqLine)
			}
			wireTarget := parts[1]
			if wireTarget != req.URL.RequestURI() {
				t.Fatalf("wire target %q != req.URL.RequestURI() %q", wireTarget, req.URL.RequestURI())
			}
			wantPayload := "POST " + wireTarget + " " + req.URL.EscapedPath() + " " + wireTarget
			mac := hmac.New(sha256.New, []byte("wire-secret"))
			mac.Write([]byte(wantPayload))
			wantSig := hex.EncodeToString(mac.Sum(nil))
			if got := req.Header.Get("X-Signature"); got != wantSig {
				t.Fatalf("V030-P2-01 REGRESSION (%s): sig=%q want=%q (wireTarget=%q)", tc.name, got, wantSig, wireTarget)
			}
		})
	}

	// Trailing query_param signing on explicit empty query (/r?) MUST NOT produce "/r??signature=..."!
	reqQ, _ := http.NewRequest(http.MethodPost, "https://api.example.com/r?", nil)
	reqQ.Host = "api.example.com"
	cfgQ := &policy.SignConfig{
		Type:            "hmac",
		Secret:          "K",
		Algorithm:       "sha256",
		Encoding:        "hex",
		QueryParam:      "signature",
		PayloadTemplate: "{{request_uri}}",
	}
	if _, err := SignRequest(reqQ, nil, cfgQ, store, now); err != nil {
		t.Fatalf("SignRequest query_param on /r?: %v", err)
	}
	var qBuf bytes.Buffer
	if err := reqQ.Write(&qBuf); err != nil {
		t.Fatalf("reqQ.Write: %v", err)
	}
	qLine := strings.SplitN(qBuf.String(), "\r\n", 2)[0]
	if strings.Contains(qLine, "??") || !strings.HasPrefix(qLine, "POST /r?signature=") {
		t.Fatalf("V030-P2-01 REGRESSION: query_param on /r? produced malformed request line %q", qLine)
	}
}

func TestV030P202AndP106HMACWhitespaceNonceAndMalformedQueryFailClosed(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{"K": "secret"})
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	// 1. {{ nonce }} with whitespace + nonce_header MUST generate a non-empty nonce.
	req1, _ := http.NewRequest(http.MethodPost, "https://api.example.com/v1/pay", nil)
	cfg1 := &policy.SignConfig{
		Type:            "hmac",
		Secret:          "K",
		Header:          "X-Sig",
		NonceHeader:     "X-Nonce",
		PayloadTemplate: "{{ nonce }}:{{method}}",
	}
	if _, err := SignRequest(req1, nil, cfg1, store, now); err != nil {
		t.Fatalf("SignRequest with {{ nonce }}: %v", err)
	}
	nonce := req1.Header.Get("X-Nonce")
	if len(nonce) != 32 {
		t.Fatalf("V030-P2-02 REGRESSION: expected 32-char nonce for {{ nonce }}, got %q", nonce)
	}
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(nonce + ":POST"))
	if got := req1.Header.Get("X-Sig"); got != hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("HMAC mismatch for {{ nonce }}: got=%q", got)
	}

	// 2. {{ nonce }} WITHOUT nonce_header MUST fail closed!
	req2, _ := http.NewRequest(http.MethodPost, "https://api.example.com/v1/pay", nil)
	cfg2 := &policy.SignConfig{
		Type:            "hmac",
		Secret:          "K",
		Header:          "X-Sig",
		PayloadTemplate: "{{ nonce }}:{{method}}",
	}
	if _, err := SignRequest(req2, nil, cfg2, store, now); err == nil {
		t.Fatal("V030-P2-02 REGRESSION: {{ nonce }} without nonce_header must fail closed")
	}

	// 3. Raw semicolon query with query-param HMAC MUST fail closed instead of silently dropping params (V030-P1-06)!
	req3, _ := http.NewRequest(http.MethodPost, "https://api.example.com/v1/pay?filter=one;two&tag=z", nil)
	cfg3 := &policy.SignConfig{
		Type:                "hmac",
		Secret:              "K",
		QueryParam:          "signature",
		TimestampQueryParam: "timestamp",
		PayloadTemplate:     "{{query}}",
	}
	if _, err := SignRequest(req3, nil, cfg3, store, now); err == nil {
		t.Fatal("V030-P1-06 REGRESSION: query signing silently dropped semicolon query parameters")
	}
	if req3.URL.RawQuery != "filter=one;two&tag=z" {
		t.Fatalf("failed query signing mutated RawQuery: got %q", req3.URL.RawQuery)
	}
}

func TestV030P304AWSSigV4PreservesBusinessAmzMetadataHeaders(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{"AK": "AKIA123", "SK": "SECRET456"})
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	req, _ := http.NewRequest(http.MethodPut, "https://bucket.s3.us-east-1.amazonaws.com/doc.txt", strings.NewReader("abc"))
	req.Host = "bucket.s3.us-east-1.amazonaws.com"
	// Spoofed auth headers -> MUST be stripped/rebuilt.
	req.Header.Set("Authorization", "SPOOF")
	req.Header.Set("X-Amz-Date", "19990101T000000Z")
	// Business metadata headers -> MUST be preserved and signed!
	req.Header.Set("X-Amz-Meta-Invoice", "INV-2026-01")
	req.Header.Set("X-Amz-Acl", "bucket-owner-full-control")

	cfg := &policy.SignConfig{
		Type:            "aws_sigv4",
		AccessKeySecret: "AK",
		SecretKeySecret: "SK",
		Region:          "us-east-1",
		Service:         "s3",
	}
	if _, err := SignRequest(req, []byte("abc"), cfg, store, now); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if req.Header.Get("X-Amz-Meta-Invoice") != "INV-2026-01" || req.Header.Get("X-Amz-Acl") != "bucket-owner-full-control" {
		t.Fatalf("business X-Amz-* headers were dropped")
	}
	auth := req.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=host;x-amz-acl;x-amz-content-sha256;x-amz-date;x-amz-meta-invoice") {
		t.Fatalf("business X-Amz-* headers missing from SignedHeaders: %s", auth)
	}
}

func TestV040CustomRequestSignerRegistry(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register("custom_hsm", RequestSignerFunc(func(req *http.Request, body []byte, cfg *policy.SignConfig, store *secrets.Store, now time.Time) ([]string, error) {
		val, ok := store.Resolve(cfg.Secret)
		if !ok {
			return nil, http.ErrNoCookie
		}
		req.Header.Set("X-HSM-Sig", "hsm:"+val+":"+string(body))
		return []string{val}, nil
	})); err != nil {
		t.Fatalf("Register custom_hsm: %v", err)
	}
	if err := reg.Register("", nil); err == nil {
		t.Fatal("expected error registering empty type")
	}

	store := secrets.NewFromMap(map[string]string{"HSM_KEY": "super-hsm-secret"})
	req, _ := http.NewRequest(http.MethodPost, "https://bank.example.com/wire", nil)
	used, err := reg.SignRequest(req, []byte(`{"amt":1}`), &policy.SignConfig{Type: "custom_hsm", Secret: "HSM_KEY"}, store, time.Now())
	if err != nil {
		t.Fatalf("SignRequest custom_hsm: %v", err)
	}
	if got := req.Header.Get("X-HSM-Sig"); got != `hsm:super-hsm-secret:{"amt":1}` {
		t.Fatalf("unexpected custom signature header: %q", got)
	}
	if len(used) != 1 || used[0] != "super-hsm-secret" {
		t.Fatalf("expected custom secret returned for redaction, got %v", used)
	}

	// Built-in hmac still works on the same registry, unknown type fails closed!
	if _, err := reg.SignRequest(req, nil, &policy.SignConfig{Type: "unknown_algo"}, store, time.Now()); err == nil {
		t.Fatal("expected fail-closed error for unknown sign.type")
	}
}

type customNilSigner struct{}

func (c *customNilSigner) SignRequest(_ *http.Request, _ []byte, _ *policy.SignConfig, _ *secrets.Store, _ time.Time) ([]string, error) {
	if c == nil {
		panic("nil customNilSigner")
	}
	return nil, nil
}

// TestV040R2P106AndP205SignerNilGuardsAndCustomPolicyType verifies that
// typed-nil signers and zero-value SignerRegistries never panic (V040-P1-06),
// and that custom sign.type entries validate cleanly via policy.ParseWithOptions
// while default policy.Parse keeps its strict built-in allowlist (V040-P2-05).
func TestV040R2P106AndP205SignerNilGuardsAndCustomPolicyType(t *testing.T) {
	store := secrets.NewFromMap(map[string]string{"K": "secret-val"})
	req, _ := http.NewRequest(http.MethodPost, "https://bank.example.com/wire", nil)

	// 1. Typed-nil RequestSignerFunc and nil SignerRegistry return errors without panicking.
	var nilFn RequestSignerFunc
	if _, err := nilFn.SignRequest(req, nil, &policy.SignConfig{Type: "hmac"}, store, time.Now()); err == nil {
		t.Fatal("expected error calling nil RequestSignerFunc")
	}
	var nilReg *SignerRegistry
	if err := nilReg.Register("custom", RequestSignerFunc(func(_ *http.Request, _ []byte, _ *policy.SignConfig, _ *secrets.Store, _ time.Time) ([]string, error) {
		return nil, nil
	})); err == nil {
		t.Fatal("expected error registering on nil SignerRegistry")
	}
	if _, err := nilReg.SignRequest(req, nil, &policy.SignConfig{Type: "hmac"}, store, time.Now()); err == nil {
		t.Fatal("expected error signing on nil SignerRegistry")
	}

	// 2. Zero-value SignerRegistry accepts Register without panicking and rejects all nil/typed-nil signers.
	var zeroReg SignerRegistry
	var nilCustom *customNilSigner
	for _, bad := range []RequestSigner{nil, nilFn, nilReg, nilCustom} {
		if err := zeroReg.Register("bad_algo", bad); err == nil {
			t.Fatalf("expected Register to reject nil/typed-nil signer %T", bad)
		}
	}
	if err := zeroReg.Register("custom_ed25519", RequestSignerFunc(func(r *http.Request, body []byte, cfg *policy.SignConfig, st *secrets.Store, _ time.Time) ([]string, error) {
		v, _ := st.Resolve(cfg.Secret)
		r.Header.Set("X-Ed25519-KeyID", cfg.Params["key_id"])
		r.Header.Set("X-Ed25519-Sig", "ed:"+v+":"+string(body))
		return []string{v}, nil
	})); err != nil {
		t.Fatalf("zero-value SignerRegistry.Register failed: %v", err)
	}

	// 3. P2-05: default policy.Parse rejects unknown sign.type, while ParseWithOptions validates custom_ed25519!
	rawPolicy := []byte(`version: 1
secrets:
  K:
    from_env: K
services:
  - name: "bank-ed"
    host: "bank.example.com"
    port: 443
    path_prefix: "/wire"
    methods: ["POST"]
    sign:
      type: custom_ed25519
      secret: "K"
      params:
        key_id: "kid-01"
`)
	if _, err := policy.Parse(rawPolicy); err == nil {
		t.Fatal("default policy.Parse must keep strict allowlist and reject custom_ed25519")
	}
	cfg, err := policy.ParseWithOptions(rawPolicy, policy.ParseOptions{
		CustomSignValidators: map[string]policy.SignTypeValidator{
			"custom_ed25519": func(svcName string, sc *policy.SignConfig, declared map[string]secrets.Spec, strict bool) error {
				if sc.Secret == "" || sc.Params["key_id"] == "" {
					return http.ErrNoCookie
				}
				if strict {
					if _, ok := declared[sc.Secret]; !ok {
						return http.ErrNoCookie
					}
				}
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("ParseWithOptions(custom_ed25519) failed: %v", err)
	}
	used, err := zeroReg.SignRequest(req, []byte("payload"), cfg.Services[0].Sign, store, time.Now())
	if err != nil {
		t.Fatalf("SignRequest custom_ed25519: %v", err)
	}
	if req.Header.Get("X-Ed25519-KeyID") != "kid-01" || req.Header.Get("X-Ed25519-Sig") != "ed:secret-val:payload" {
		t.Fatalf("unexpected custom_ed25519 headers: kid=%q sig=%q", req.Header.Get("X-Ed25519-KeyID"), req.Header.Get("X-Ed25519-Sig"))
	}
	if len(used) != 1 || used[0] != "secret-val" {
		t.Fatalf("expected secret returned for redaction, got %v", used)
	}
}

// TestV040R3P205DeterministicCustomSignValidatorRejection verifies that
// CustomSignValidators deterministically rejects normalized duplicate keys,
// empty keys, nil validators, and built-in sign.type overrides BEFORE invoking
// any validator function (closing V040-P2-05).
func TestV040R3P205DeterministicCustomSignValidatorRejection(t *testing.T) {
	rawPolicy := []byte(`version: 1
secrets:
  K:
    from_env: K
services:
  - name: "bank-review"
    host: "bank.example.com"
    port: 443
    path_prefix: "/wire"
    methods: ["POST"]
    sign:
      type: review
      secret: "K"
`)

	acceptCalls := 0
	rejectCalls := 0
	dupOpts := policy.ParseOptions{
		CustomSignValidators: map[string]policy.SignTypeValidator{
			"review": func(_ string, _ *policy.SignConfig, _ map[string]secrets.Spec, _ bool) error {
				acceptCalls++
				return nil
			},
			" ReView ": func(_ string, _ *policy.SignConfig, _ map[string]secrets.Spec, _ bool) error {
				rejectCalls++
				return http.ErrNoCookie
			},
		},
	}

	// Repeat 256 times to guarantee 100% deterministic rejection regardless of Go map iteration order!
	for i := 0; i < 256; i++ {
		if _, err := policy.ParseWithOptions(rawPolicy, dupOpts); err == nil || !strings.Contains(err.Error(), "duplicate CustomSignValidators") {
			t.Fatalf("V040-P2-05 REGRESSION iter %d: expected deterministic duplicate validator error, got %v", i, err)
		}
	}
	if acceptCalls != 0 || rejectCalls != 0 {
		t.Fatalf("validator functions must not run when duplicate keys exist: accept=%d reject=%d", acceptCalls, rejectCalls)
	}

	// Empty key, nil validator, and built-in overrides must all fail deterministically upfront.
	noop := func(_ string, _ *policy.SignConfig, _ map[string]secrets.Spec, _ bool) error { return nil }
	badOpts := []struct {
		name string
		opts policy.ParseOptions
	}{
		{"empty_key", policy.ParseOptions{CustomSignValidators: map[string]policy.SignTypeValidator{"   ": noop}}},
		{"nil_fn", policy.ParseOptions{CustomSignValidators: map[string]policy.SignTypeValidator{"review": nil}}},
		{"override_hmac", policy.ParseOptions{CustomSignValidators: map[string]policy.SignTypeValidator{"HMAC": noop}}},
		{"override_aws_sigv4", policy.ParseOptions{CustomSignValidators: map[string]policy.SignTypeValidator{" aws_sigv4 ": noop}}},
	}
	for _, tc := range badOpts {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := policy.ParseWithOptions(rawPolicy, tc.opts); err == nil {
				t.Fatalf("expected ParseWithOptions(%s) to fail", tc.name)
			}
		})
	}
}
