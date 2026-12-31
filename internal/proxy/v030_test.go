package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1vk3y/wirefuse/internal/audit"
	"github.com/1vk3y/wirefuse/internal/ca"
	"github.com/1vk3y/wirefuse/internal/hitl"
	"github.com/1vk3y/wirefuse/internal/metrics"
	"github.com/1vk3y/wirefuse/internal/policy"
	"github.com/1vk3y/wirefuse/internal/secrets"
)

func TestV030MultiAgentConnectAuthIsolationHijackDefenseAndTunnelRevocation(t *testing.T) {
	var (
		mu              sync.Mutex
		upstreamCalls   int
		leakedProxyAuth bool
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamCalls++
		if r.Header.Get("Proxy-Authorization") != "" {
			leakedProxyAuth = true
		}
		mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"SETTLED"}`)
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	tmp := t.TempDir()
	rootCA, err := ca.LoadOrCreate(filepath.Join(tmp, "ca"))
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer func() { _ = auditLog.Close() }()

	stateStore, err := policy.OpenState(filepath.Join(tmp, "state.json"))
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	defer func() { _ = stateStore.Close() }()

	buildPolicy := func(botADisabled bool) *policy.Config {
		cfgYAML := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_mode: async
  approval_ttl: 2m
secrets:
  TOK_A:
    from_env: TOK_A
  TOK_B:
    from_env: TOK_B
agents:
  - id: "bot-a"
    token_secret: "TOK_A"
    disabled: %v
  - id: "bot-b"
    token_secret: "TOK_B"
services:
  - name: "shared-bank"
    host: "%s"
    port: %d
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 90
      hard_deny_above: 500
      daily_limit: 100
  - name: "bot-a-vault"
    host: "%s"
    port: %d
    agents: ["bot-a"]
    path_prefix: "/v1/vault"
    methods: ["POST"]
`, botADisabled, upURL.Hostname(), upPort, upURL.Hostname(), upPort)
		cfg, err := policy.Parse([]byte(cfgYAML))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return cfg
	}

	cfg := buildPolicy(false)
	secStore := secrets.NewFromMap(map[string]string{
		"TOK_A": "secret-token-alpha-v1",
		"TOK_B": "secret-token-beta-v1",
	})
	if err := stateStore.BindEnforcedSpecs(policy.EnforcedLedgerSpecs(cfg)); err != nil {
		t.Fatalf("BindEnforcedSpecs: %v", err)
	}

	gate := hitl.NewGate(2*time.Minute, "async", nil)
	defer gate.Close()
	mreg := metrics.NewRegistry("0.3.0-test")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(ln.Addr().String(), Options{
		CA:                   rootCA,
		Engine:               policy.NewEngine(cfg, stateStore),
		Secrets:              secStore,
		Gate:                 gate,
		Audit:                auditLog,
		Metrics:              mreg,
		AllowPrivateUpstream: true,
		UpstreamTLSConfig:    upstream.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Shutdown(t.Context()) }()

	caPool := rootCA.CertPool()
	newAgentClient := func(user, pass string, keepAlive bool) *http.Client {
		pu := &url.URL{Scheme: "http", Host: ln.Addr().String()}
		if user != "" {
			pu.User = url.UserPassword(user, pass)
		}
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(pu),
				TLSClientConfig:   &tls.Config{RootCAs: caPool},
				DisableKeepAlives: !keepAlive,
			},
		}
	}

	// 1. Missing Proxy-Authorization on CONNECT MUST fail closed (407 before TLS MITM).
	anonClient := newAgentClient("", "", false)
	if _, err := anonClient.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":10}`)); err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
		t.Fatalf("expected 407 Proxy Authentication Required for anonymous CONNECT, got err=%v", err)
	}
	// Wrong password MUST fail closed (407).
	badClient := newAgentClient("bot-a", "wrong-token", false)
	if _, err := badClient.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":10}`)); err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
		t.Fatalf("expected 407 for invalid agent token, got err=%v", err)
	}

	// Also verify duplicate agent tokens are rejected fail-closed at authenticator creation.
	dupStore := secrets.NewFromMap(map[string]string{"TOK_A": "same-tok", "TOK_B": "same-tok"})
	if _, err := NewAgentAuthenticator(cfg, dupStore); !errors.Is(err, ErrDuplicateAgentToken) {
		t.Fatalf("expected ErrDuplicateAgentToken, got %v", err)
	}

	// Also verify Bearer Proxy-Authorization works on plain forward auth helper.
	auth, err := NewAgentAuthenticator(cfg, secStore)
	if err != nil {
		t.Fatalf("NewAgentAuthenticator: %v", err)
	}
	if aid, _, err := auth.Authenticate("Bearer secret-token-beta-v1"); err != nil || aid != "bot-b" {
		t.Fatalf("Bearer auth failed: aid=%q err=%v", aid, err)
	}

	// 2. bot-a spends 90 -> 200; bot-a spends 20 -> 403 DAILY_LIMIT_EXCEEDED; bot-b spends 90 -> 200!
	clientA := newAgentClient("bot-a", "secret-token-alpha-v1", true)
	defer clientA.CloseIdleConnections()
	clientB := newAgentClient("bot-b", "secret-token-beta-v1", false)

	resp, err := clientA.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":90}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bot-a 90: status=%v err=%v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	resp, err = clientA.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":20}`))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bot-a 20 expected 403 DAILY_LIMIT_EXCEEDED: resp=%v err=%v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	resp, err = clientB.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":90}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bot-b 90 should be isolated from bot-a cap: resp=%v err=%v", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// 3. bot-b hitting bot-a-only route returns 403 AGENT_DENIED!
	resp, err = clientB.Post(upstream.URL+"/v1/vault", "application/json", strings.NewReader(`{}`))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bot-b /v1/vault expected 403 AGENT_DENIED: resp=%v err=%v", resp, err)
	}
	bDenied, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(bDenied), "AGENT_DENIED") {
		t.Fatalf("expected AGENT_DENIED body, got %s", string(bDenied))
	}

	// 4. Cross-Agent Approval Hijack Defense:
	// Reset bot-a/bot-b to fresh limit via higher daily limit? Use amount=95 on a fresh service or wait:
	// bot-a currently spent 90/100; let's reload with daily_limit=1000 (compatible same unit!) to test HITL!
	cfgBigCapYAML := strings.Replace(fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_mode: async
  approval_ttl: 2m
secrets:
  TOK_A:
    from_env: TOK_A
  TOK_B:
    from_env: TOK_B
agents:
  - id: "bot-a"
    token_secret: "TOK_A"
  - id: "bot-b"
    token_secret: "TOK_B"
services:
  - name: "shared-bank"
    host: "%s"
    port: %d
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 90
      hard_deny_above: 500
      daily_limit: 1000
  - name: "bot-a-vault"
    host: "%s"
    port: %d
    agents: ["bot-a"]
    path_prefix: "/v1/vault"
    methods: ["POST"]
`, upURL.Hostname(), upPort, upURL.Hostname(), upPort), "", "", 0)
	cfgBigCap, err := policy.Parse([]byte(cfgBigCapYAML))
	if err != nil {
		t.Fatalf("Parse big cap: %v", err)
	}
	srv.Reload(policy.NewEngine(cfgBigCap, stateStore), secStore)

	// bot-a sends $200 (> auto_allow_max 90) -> 428 APPROVAL_REQUIRED!
	resp, err = clientA.Post(upstream.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":200}`))
	if err != nil || resp.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("bot-a $200 expected 428: resp=%v err=%v", resp, err)
	}
	var escBody struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&escBody)
	_ = resp.Body.Close()
	if escBody.ApprovalID == "" {
		t.Fatal("missing approval_id")
	}

	// Verify ticket attributes AgentID == "bot-a"!
	pending := gate.ListPending()
	if len(pending) != 1 || pending[0].AgentID != "bot-a" {
		t.Fatalf("expected ticket attributed to bot-a, got %+v", pending)
	}
	if _, err := gate.Approve(escBody.ApprovalID, "approved-for-bot-a"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// bot-b attempts to hijack bot-a's approved ticket with IDENTICAL payload + X-WireFuse-Approval-ID -> MUST FAIL 403 INTENT_MISMATCH!
	hijackReq, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/transfer", strings.NewReader(`{"amount":200}`))
	hijackReq.Header.Set("Content-Type", "application/json")
	hijackReq.Header.Set(hitl.ApprovalHeader, escBody.ApprovalID)
	hResp, err := clientB.Do(hijackReq)
	if err != nil || hResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bot-b hijack expected 403 INTENT_MISMATCH: resp=%v err=%v", hResp, err)
	}
	hBody, _ := io.ReadAll(hResp.Body)
	_ = hResp.Body.Close()
	if !strings.Contains(string(hBody), "INTENT_MISMATCH") {
		t.Fatalf("expected INTENT_MISMATCH for cross-agent ticket hijack, got %s", string(hBody))
	}

	// Legit bot-a retries with its own tunnel -> 200 OK!
	retryReq, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/transfer", strings.NewReader(`{"amount":200}`))
	retryReq.Header.Set("Content-Type", "application/json")
	retryReq.Header.Set(hitl.ApprovalHeader, escBody.ApprovalID)
	okResp, err := clientA.Do(retryReq)
	if err != nil || okResp.StatusCode != http.StatusOK {
		t.Fatalf("bot-a approved retry expected 200: resp=%v err=%v", okResp, err)
	}
	_, _ = io.Copy(io.Discard, okResp.Body)
	_ = okResp.Body.Close()

	// 5. Live Keep-Alive CONNECT Tunnel Revocation via Hot Reload!
	// clientA currently holds an open authenticated HTTPS CONNECT keep-alive tunnel.
	// Rotate bot-a's token via Reload -> next request on the SAME keep-alive tunnel MUST get 407 AGENT_REVOKED!
	rotatedSecrets := secrets.NewFromMap(map[string]string{
		"TOK_A": "secret-token-alpha-v2-ROTATED",
		"TOK_B": "secret-token-beta-v1",
	})
	srv.Reload(policy.NewEngine(cfgBigCap, stateStore), rotatedSecrets)

	revokedResp, err := clientA.Post(upstream.URL+"/v1/vault", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("revoked keep-alive request transport err: %v", err)
	}
	revBody, _ := io.ReadAll(revokedResp.Body)
	_ = revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusProxyAuthRequired || !strings.Contains(string(revBody), "AGENT_REVOKED") {
		t.Fatalf("expected 407 AGENT_REVOKED on live keep-alive tunnel after token rotation, got status=%d body=%s", revokedResp.StatusCode, string(revBody))
	}

	mu.Lock()
	gotCalls := upstreamCalls
	gotLeak := leakedProxyAuth
	mu.Unlock()
	if gotLeak {
		t.Fatal("Proxy-Authorization header leaked to upstream!")
	}
	if gotCalls != 3 {
		t.Fatalf("expected exactly 3 legit upstream calls (bot-a 90, bot-b 90, bot-a approved 200), got %d", gotCalls)
	}

	_ = auditLog.Close()
	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit.VerifyFile: %v", err)
	}
	rawAudit, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(rawAudit), `"agent_id":"bot-a"`) || !strings.Contains(string(rawAudit), `"agent_id":"bot-b"`) {
		t.Fatalf("audit chain missing agent_id attribution:\n%s", string(rawAudit))
	}
}

func generateTestPKI(t *testing.T, dir string) (serverCA, serverCert, serverKey, clientCA, clientV1Cert, clientV1Key, clientV2Cert, clientV2Key, expiredCert, expiredKey string) {
	t.Helper()
	makeCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen CA key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("create CA cert: %v", err)
		}
		cert, _ := x509.ParseCertificate(der)
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		return cert, key, pemBytes
	}
	issueLeaf := func(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isServer bool, notBefore, notAfter time.Time, certPath, keyPath string, keyPerm os.FileMode) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen leaf key: %v", err)
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(key)
		_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), keyPerm)
	}

	sCA, sCAKey, sCAPEM := makeCA("test-upstream-server-ca")
	cCA, cCAKey, cCAPEM := makeCA("test-upstream-client-ca")

	serverCA = filepath.Join(dir, "server-ca.pem")
	clientCA = filepath.Join(dir, "client-ca.pem")
	_ = os.WriteFile(serverCA, sCAPEM, 0o644)
	_ = os.WriteFile(clientCA, cCAPEM, 0o644)

	now := time.Now()
	serverCert = filepath.Join(dir, "server.crt")
	serverKey = filepath.Join(dir, "server.key")
	issueLeaf(sCA, sCAKey, "127.0.0.1", true, now.Add(-time.Hour), now.Add(24*time.Hour), serverCert, serverKey, 0o600)

	clientV1Cert = filepath.Join(dir, "client-v1.crt")
	clientV1Key = filepath.Join(dir, "client-v1.key")
	issueLeaf(cCA, cCAKey, "wirefuse-client-v1", false, now.Add(-time.Hour), now.Add(24*time.Hour), clientV1Cert, clientV1Key, 0o600)

	clientV2Cert = filepath.Join(dir, "client-v2.crt")
	clientV2Key = filepath.Join(dir, "client-v2.key")
	issueLeaf(cCA, cCAKey, "wirefuse-client-v2", false, now.Add(-time.Hour), now.Add(24*time.Hour), clientV2Cert, clientV2Key, 0o600)

	expiredCert = filepath.Join(dir, "client-expired.crt")
	expiredKey = filepath.Join(dir, "client-expired.key")
	issueLeaf(cCA, cCAKey, "wirefuse-expired", false, now.Add(-48*time.Hour), now.Add(-time.Hour), expiredCert, expiredKey, 0o600)
	return
}

func TestV030UpstreamMTLSAndCertRotationHotReload(t *testing.T) {
	tmp := t.TempDir()
	serverCA, serverCert, serverKey, clientCA, c1Cert, c1Key, c2Cert, c2Key, expCert, expKey := generateTestPKI(t, tmp)

	// Start a strict mTLS upstream server requiring client certs signed by clientCA!
	srvCert, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	clientCAPEM, _ := os.ReadFile(clientCA)
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(clientCAPEM)

	mtlsUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(rw, "missing client cert", http.StatusUnauthorized)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]string{
			"client_cn": r.TLS.PeerCertificates[0].Subject.CommonName,
		})
	}))
	mtlsUpstream.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}
	mtlsUpstream.StartTLS()
	defer mtlsUpstream.Close()

	upURL, _ := url.Parse(mtlsUpstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	makeCfg := func(certFile, keyFile, caFile string) *policy.Config {
		doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: "bank-mtls"
    host: "%s"
    port: %d
    path_prefix: "/v1/wire"
    methods: ["POST"]
    tls:
      client_cert_file: %q
      client_key_file: %q
      ca_file: %q
`, upURL.Hostname(), upPort, certFile, keyFile, caFile)
		cfg, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatalf("Parse mTLS cfg: %v", err)
		}
		return cfg
	}

	// 1. Fail-closed checks: expired client cert, corrupt CA bundle, and 0644 key permissions (Unix).
	if _, err := BuildServiceTransports(makeCfg(expCert, expKey, serverCA), nil, true); err == nil {
		t.Fatal("expected BuildServiceTransports to reject expired client cert")
	}
	badCA := filepath.Join(tmp, "bad-ca.pem")
	_ = os.WriteFile(badCA, []byte("not a valid PEM"), 0o644)
	if _, err := BuildServiceTransports(makeCfg(c1Cert, c1Key, badCA), nil, true); err == nil {
		t.Fatal("expected BuildServiceTransports to reject invalid ca_file")
	}
	if runtime.GOOS != "windows" {
		unsafeKey := filepath.Join(tmp, "unsafe-0644.key")
		rawKey, _ := os.ReadFile(c1Key)
		_ = os.WriteFile(unsafeKey, rawKey, 0o644)
		if _, err := BuildServiceTransports(makeCfg(c1Cert, unsafeKey, serverCA), nil, true); err == nil {
			t.Fatal("expected BuildServiceTransports to reject 0644 client_key_file")
		}
	}

	// 2. Start WireFuse proxy with client-v1 mTLS certificate!
	rootCA, err := ca.LoadOrCreate(filepath.Join(tmp, "ca"))
	if err != nil {
		t.Fatalf("ca: %v", err)
	}
	st, _ := policy.OpenState("")
	cfg1 := makeCfg(c1Cert, c1Key, serverCA)
	tr1, err := BuildServiceTransports(cfg1, nil, true)
	if err != nil {
		t.Fatalf("BuildServiceTransports v1: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(ln.Addr().String(), Options{
		CA:                   rootCA,
		Engine:               policy.NewEngine(cfg1, st),
		Secrets:              secrets.NewFromMap(nil),
		ServiceTransports:    tr1,
		AllowPrivateUpstream: true,
	})
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Shutdown(t.Context()) }()

	caPool := rootCA.CertPool()
	pURL, _ := url.Parse("http://" + ln.Addr().String())
	agentClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			TLSClientConfig:   &tls.Config{RootCAs: caPool},
			DisableKeepAlives: true,
		},
	}

	r1, err := agentClient.Post(mtlsUpstream.URL+"/v1/wire", "application/json", strings.NewReader(`{"ok":true}`))
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("mTLS v1 request failed: resp=%v err=%v", r1, err)
	}
	var body1 map[string]string
	_ = json.NewDecoder(r1.Body).Decode(&body1)
	_ = r1.Body.Close()
	if body1["client_cn"] != "wirefuse-client-v1" {
		t.Fatalf("expected client_cn=wirefuse-client-v1, got %+v", body1)
	}

	// 3. Hot-reload rotated client-v2 mTLS certificate with ZERO downtime!
	cfg2 := makeCfg(c2Cert, c2Key, serverCA)
	tr2, err := BuildServiceTransports(cfg2, nil, true)
	if err != nil {
		t.Fatalf("BuildServiceTransports v2: %v", err)
	}
	srv.ReloadRuntime(policy.NewEngine(cfg2, st), secrets.NewFromMap(nil), nil, tr2)

	r2, err := agentClient.Post(mtlsUpstream.URL+"/v1/wire", "application/json", strings.NewReader(`{"ok":true}`))
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("mTLS v2 request after hot-reload failed: resp=%v err=%v", r2, err)
	}
	var body2 map[string]string
	_ = json.NewDecoder(r2.Body).Decode(&body2)
	_ = r2.Body.Close()
	if body2["client_cn"] != "wirefuse-client-v2" {
		t.Fatalf("expected rotated client_cn=wirefuse-client-v2, got %+v", body2)
	}
}

func TestV030DynamicSigningHMACAndAWSSigV4WithHITLAndRedaction(t *testing.T) {
	const hmacSecret = "ultra-secret-exchange-signing-key-777"
	const awsAK = "AKIAWIREFUSEEXAMPLE01"
	const awsSK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYWIREFUSEKEY"
	const awsST = "IQoJb3JpZ2luX2VjEC4aCXVzLWVhc3QtMQ=="

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/withdraw":
			// Verify HMAC-SHA256 header signature!
			ts := r.Header.Get("X-Timestamp")
			gotSig := r.Header.Get("X-Signature")
			payload := ts + "POST/v1/withdraw" + string(bodyBytes)
			mac := hmac.New(sha256.New, []byte(hmacSecret))
			mac.Write([]byte(payload))
			wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
			if gotSig != wantSig {
				http.Error(rw, fmt.Sprintf("bad hmac: got=%s want=%s", gotSig, wantSig), http.StatusUnauthorized)
				return
			}
			// Deliberately echo signing secret in response to prove 5-layer redaction catches it!
			rw.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(rw, `{"status":"OK","leaked_debug":"%s"}`, hmacSecret)

		case "/sapi/v1/withdraw":
			// Verify Binance-style trailing &signature= query HMAC!
			rawQ := r.URL.RawQuery
			idx := strings.LastIndex(rawQ, "&signature=")
			if idx < 0 {
				http.Error(rw, "missing trailing signature", http.StatusUnauthorized)
				return
			}
			mac := hmac.New(sha256.New, []byte(hmacSecret))
			mac.Write([]byte(rawQ[:idx]))
			if rawQ[idx+len("&signature="):] != hex.EncodeToString(mac.Sum(nil)) {
				http.Error(rw, "bad trailing query hmac", http.StatusUnauthorized)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rw, `{"status":"BINANCE_OK"}`)

		case "/bucket/key.txt":
			// Verify AWS SigV4 Authorization header structure and X-Amz-* headers!
			auth := r.Header.Get("Authorization")
			amzDate := r.Header.Get("X-Amz-Date")
			amzHash := r.Header.Get("X-Amz-Content-Sha256")
			amzTok := r.Header.Get("X-Amz-Security-Token")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+awsAK+"/") || len(amzDate) != 16 || amzTok != awsST {
				http.Error(rw, "invalid sigv4 headers: "+auth, http.StatusUnauthorized)
				return
			}
			sum := sha256.Sum256(bodyBytes)
			if amzHash != hex.EncodeToString(sum[:]) {
				http.Error(rw, "body sha256 mismatch", http.StatusUnauthorized)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(rw, `{"status":"AWS_OK","echo_sk":"%s"}`, awsSK)

		default:
			http.NotFound(rw, r)
		}
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	cfgYAML := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_mode: async
secrets:
  EXCH_SECRET:
    from_env: EXCH_SECRET
  AWS_AK:
    from_env: AWS_AK
  AWS_SK:
    from_env: AWS_SK
  AWS_ST:
    from_env: AWS_ST
services:
  - name: "exch-header-hmac"
    host: "%s"
    port: %d
    path_prefix: "/v1/withdraw"
    methods: ["POST"]
    sign:
      type: hmac
      secret: EXCH_SECRET
      algorithm: sha256
      encoding: hex
      header: X-Signature
      header_prefix: "sha256="
      timestamp_header: X-Timestamp
      timestamp_format: unix_ms
      payload_template: "{{timestamp}}{{method}}{{path}}{{body}}"
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
    rules:
      auto_allow_max: 100
      hard_deny_above: 1000
  - name: "exch-query-hmac"
    host: "%s"
    port: %d
    path_prefix: "/sapi/v1/withdraw"
    methods: ["POST"]
    sign:
      type: hmac
      secret: EXCH_SECRET
      query_param: signature
      timestamp_query_param: timestamp
      timestamp_format: unix_ms
      payload_template: "{{query}}"
    extract:
      format: form
      amount: "amount"
      amount_scale: 1
    rules:
      auto_allow_max: 50
      hard_deny_above: 500
  - name: "aws-s3"
    host: "%s"
    port: %d
    path_prefix: "/bucket/"
    methods: ["PUT"]
    sign:
      type: aws_sigv4
      access_key_secret: AWS_AK
      secret_key_secret: AWS_SK
      session_token_secret: AWS_ST
      region: us-east-1
      service: s3
`, upURL.Hostname(), upPort, upURL.Hostname(), upPort, upURL.Hostname(), upPort)

	cfg, err := policy.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("Parse signing cfg: %v", err)
	}
	tmp := t.TempDir()
	rootCA, _ := ca.LoadOrCreate(filepath.Join(tmp, "ca"))
	st, _ := policy.OpenState("")
	gate := hitl.NewGate(2*time.Minute, "async", nil)
	defer gate.Close()
	secStore := secrets.NewFromMap(map[string]string{
		"EXCH_SECRET": hmacSecret,
		"AWS_AK":      awsAK,
		"AWS_SK":      awsSK,
		"AWS_ST":      awsST,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(ln.Addr().String(), Options{
		CA:                   rootCA,
		Engine:               policy.NewEngine(cfg, st),
		Secrets:              secStore,
		Gate:                 gate,
		AllowPrivateUpstream: true,
		UpstreamTLSConfig:    upstream.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Shutdown(t.Context()) }()

	caPool := rootCA.CertPool()
	pURL, _ := url.Parse("http://" + ln.Addr().String())
	agent := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			TLSClientConfig:   &tls.Config{RootCAs: caPool},
			DisableKeepAlives: true,
		},
	}

	// 1. Header HMAC signed right before dispatch + echoed signing secret REDACTED!
	r1, err := agent.Post(upstream.URL+"/v1/withdraw", "application/json", strings.NewReader(`{"amount":50}`))
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("header HMAC failed: resp=%v err=%v", r1, err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if strings.Contains(string(b1), hmacSecret) || r1.Header.Get("X-WireFuse-Redacted") != "true" {
		t.Fatalf("signing secret was NOT redacted! hdr=%q body=%s", r1.Header.Get("X-WireFuse-Redacted"), string(b1))
	}

	// 2. Query HMAC with async HITL: first call 428, operator approves, retried call gets fresh timestamp & valid signature!
	r2a, err := agent.Post(upstream.URL+"/sapi/v1/withdraw?coin=USDT", "application/x-www-form-urlencoded", strings.NewReader("amount=200"))
	if err != nil || r2a.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("query HMAC escalate expected 428: resp=%v err=%v", r2a, err)
	}
	var esc struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.NewDecoder(r2a.Body).Decode(&esc)
	_ = r2a.Body.Close()
	if _, err := gate.Approve(esc.ApprovalID, "ok"); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	req2b, _ := http.NewRequest(http.MethodPost, upstream.URL+"/sapi/v1/withdraw?coin=USDT", strings.NewReader("amount=200"))
	req2b.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2b.Header.Set(hitl.ApprovalHeader, esc.ApprovalID)
	r2b, err := agent.Do(req2b)
	if err != nil || r2b.StatusCode != http.StatusOK {
		t.Fatalf("query HMAC approved retry failed: resp=%v err=%v", r2b, err)
	}
	_, _ = io.Copy(io.Discard, r2b.Body)
	_ = r2b.Body.Close()

	// 3. AWS SigV4 PUT with session token + echoed AWS secret key REDACTED!
	req3, _ := http.NewRequest(http.MethodPut, upstream.URL+"/bucket/key.txt", strings.NewReader("hello-s3"))
	r3, err := agent.Do(req3)
	if err != nil || r3.StatusCode != http.StatusOK {
		t.Fatalf("AWS SigV4 failed: resp=%v err=%v", r3, err)
	}
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if strings.Contains(string(b3), awsSK) || r3.Header.Get("X-WireFuse-Redacted") != "true" {
		t.Fatalf("AWS secret key was NOT redacted! body=%s", string(b3))
	}
}

func TestV030EndToEndMultiCurrencyAndGraphQLProxyPipeline(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"data":{"transfer":{"id":"tx_gql_1"}}}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	cfgYAML := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_mode: async
services:
  - name: "gql-bank"
    host: "%s"
    port: %d
    path_prefix: "/graphql"
    methods: ["POST"]
    extract:
      format: graphql
      graphql_operations: ["Transfer"]
      graphql_root_fields: ["transfer"]
      amount: "args.amount"
      amount_scale: 1
      currency: "args.currency"
      payee: "args.to"
    rules:
      currency_limits:
        USD:
          auto_allow_max: 100
          hard_deny_above: 500
          daily_limit: 120
        EUR:
          auto_allow_max: 100
          hard_deny_above: 500
          daily_limit: 120
`, upURL.Hostname(), upPort)

	cfg, err := policy.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	tmp := t.TempDir()
	rootCA, _ := ca.LoadOrCreate(filepath.Join(tmp, "ca"))
	stateStore, err := policy.OpenState(filepath.Join(tmp, "state.json"))
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer func() { _ = stateStore.Close() }()
	if err := stateStore.BindEnforcedSpecs(policy.EnforcedLedgerSpecs(cfg)); err != nil {
		t.Fatalf("BindEnforcedSpecs: %v", err)
	}
	gate := hitl.NewGate(2*time.Minute, "async", nil)
	defer gate.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(ln.Addr().String(), Options{
		CA:                   rootCA,
		Engine:               policy.NewEngine(cfg, stateStore),
		Secrets:              secrets.NewFromMap(nil),
		Gate:                 gate,
		AllowPrivateUpstream: true,
		UpstreamTLSConfig:    upstream.Client().Transport.(*http.Transport).TLSClientConfig,
	})
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Shutdown(t.Context()) }()

	caPool := rootCA.CertPool()
	pURL, _ := url.Parse("http://" + ln.Addr().String())
	agent := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			TLSClientConfig:   &tls.Config{RootCAs: caPool},
			DisableKeepAlives: true,
		},
	}

	postGQL := func(body string) *http.Response {
		r, err := agent.Post(upstream.URL+"/graphql", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("post gql: %v", err)
		}
		return r
	}

	// 1. USD 80 -> 200 OK (committed under gql-bank|cur=USD).
	r1 := postGQL(`{"operationName":"Transfer","query":"mutation Transfer($amount:Int!,$currency:String!,$to:String!){transfer(amount:$amount,currency:$currency,to:$to){id}}","variables":{"amount":80,"currency":"USD","to":"vendor_ok"}}`)
	_, _ = io.Copy(io.Discard, r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("USD 80 expected 200, got %d", r1.StatusCode)
	}

	// 2. EUR 110 -> 428 ESCALATE (reserved & cleanly released under gql-bank|cur=EUR!).
	r2 := postGQL(`{"operationName":"Transfer","query":"mutation Transfer($amount:Int!,$currency:String!,$to:String!){transfer(amount:$amount,currency:$currency,to:$to){id}}","variables":{"amount":110,"currency":"EUR","to":"vendor_ok"}}`)
	_, _ = io.Copy(io.Discard, r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("EUR 110 expected 428, got %d", r2.StatusCode)
	}
	// Verify EUR reservation was cleanly released on 428 (spend == 0) while USD remains 80!
	if got := stateStore.DailySpendSnapshot("gql-bank|cur=EUR"); got != 0 {
		t.Fatalf("EUR reservation not released after 428: spend=%d", got)
	}
	if got := stateStore.DailySpendSnapshot("gql-bank|cur=USD"); got != 80 {
		t.Fatalf("USD committed spend mismatch: got=%d want=80", got)
	}

	// 3. EUR 90 -> 200 OK (proves EUR cap is completely independent of USD 80!).
	r3 := postGQL(`{"operationName":"Transfer","query":"mutation Transfer($amount:Int!,$currency:String!,$to:String!){transfer(amount:$amount,currency:$currency,to:$to){id}}","variables":{"amount":90,"currency":"EUR","to":"vendor_ok"}}`)
	_, _ = io.Copy(io.Discard, r3.Body)
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("EUR 90 expected 200, got %d", r3.StatusCode)
	}

	// 4. Verify Basic auth encoding helper isn't unused if imported.
	_ = base64.StdEncoding
}

func TestV030P101PlainForwardSingleRuntimeSnapshot(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(rw, `{"rev":%q}`, r.Header.Get("X-Rev"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	makeRev := func(rev, tok string) (*policy.Engine, *secrets.Store) {
		cfg, err := policy.Parse([]byte(fmt.Sprintf(`version: 1
secrets:
  TOK:
    from_env: TOK
  REV:
    from_env: REV
agents:
  - id: "bot-a"
    token_secret: "TOK"
services:
  - name: "svc"
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/op"
    methods: ["POST"]
    inject:
      headers:
        X-Rev: "{{VAULT:REV}}"
`, upURL.Hostname(), upPort)))
		if err != nil {
			t.Fatalf("Parse rev %s: %v", rev, err)
		}
		st, _ := policy.OpenState("")
		return policy.NewEngine(cfg, st), secrets.NewFromMap(map[string]string{"TOK": tok, "REV": rev})
	}

	eng1, sec1 := makeRev("v1", "tok-v1")
	eng2, sec2 := makeRev("v2", "tok-v2")

	srv := New("127.0.0.1:0", Options{
		Engine:               eng1,
		Secrets:              sec1,
		AllowPrivateUpstream: true,
	})

	// Acquire v1 snapshot, swap server to v2 (different token!), and verify a
	// plain-forward request bound to rt1 authenticates with tok-v1 AND injects X-Rev=v1!
	rt1 := srv.acquireRuntime()
	srv.Reload(eng2, sec2)

	req := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/op", strings.NewReader(`{}`))
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("bot-a:tok-v1")))
	rec := httptest.NewRecorder()
	aid, dig, ok := srv.authenticateProxyRequestWithRuntime(rec, req, upURL.Host, rt1)
	if !ok || aid != "bot-a" {
		srv.releaseRuntime(rt1)
		t.Fatalf("expected auth with rt1 tok-v1 to succeed, ok=%v aid=%q status=%d", ok, aid, rec.Code)
	}
	srv.handlePipelineWithRuntime(rec, req, upURL.Host, upURL.Hostname(), upPort, false, aid, dig, false, rt1)
	srv.releaseRuntime(rt1)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"rev":"v1"`) {
		t.Fatalf("V030-P1-01 REGRESSION: plain-forward mixed auth rev v1 with pipeline rev v2: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestV030P106ShadowQuerySigningNeverSilentlyDropsSemicolonParams(t *testing.T) {
	var seenQueries []string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenQueries = append(seenQueries, r.URL.RawQuery)
		mu.Unlock()
		rw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(rw, `{"ok":true}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	cfg, err := policy.Parse([]byte(fmt.Sprintf(`version: 1
secrets:
  K:
    from_env: K
services:
  - name: "shadow-qsign"
    host: "%s"
    port: %d
    enforcement: shadow
    allow_insecure_http: true
    path_prefix: "/qsign"
    methods: ["POST"]
    sign:
      type: hmac
      secret: K
      query_param: signature
      payload_template: "{{query}}"
  - name: "shadow-plain"
    host: "%s"
    port: %d
    enforcement: shadow
    allow_insecure_http: true
    path_prefix: "/plain"
    methods: ["POST"]
`, upURL.Hostname(), upPort, upURL.Hostname(), upPort)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	st, _ := policy.OpenState("")
	srv := New("127.0.0.1:0", Options{
		Engine:               policy.NewEngine(cfg, st),
		Secrets:              secrets.NewFromMap(map[string]string{"K": "sec"}),
		AllowPrivateUpstream: true,
	})

	// 1. Shadow + query signing with raw ';' MUST fail closed (400 INVALID_QUERY) instead of dropping filter=one;two!
	req1 := httptest.NewRequest(http.MethodPost, upstream.URL+"/qsign?filter=one;two&tag=z", strings.NewReader(`{}`))
	rec1 := httptest.NewRecorder()
	srv.handlePlainForward(rec1, req1)
	if rec1.Code != http.StatusBadRequest || !strings.Contains(rec1.Body.String(), "INVALID_QUERY") {
		t.Fatalf("V030-P1-06 REGRESSION: expected 400 INVALID_QUERY on semicolon query signing, got %d %s", rec1.Code, rec1.Body.String())
	}

	// 2. Shadow WITHOUT query rewrite preserves raw query verbatim!
	req2 := httptest.NewRequest(http.MethodPost, upstream.URL+"/plain?filter=one;two&tag=z", strings.NewReader(`{}`))
	rec2 := httptest.NewRecorder()
	srv.handlePlainForward(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("shadow plain without rewrite expected 200, got %d %s", rec2.Code, rec2.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenQueries) != 1 || seenQueries[0] != "filter=one;two&tag=z" {
		t.Fatalf("unexpected upstream queries: %v", seenQueries)
	}
}

func TestV030P203FXAuditAttributionAndRateChangeReconfirmation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	makeCfg := func(eurRate string) *policy.Config {
		cfg, err := policy.Parse([]byte(fmt.Sprintf(`version: 1
defaults:
  approval_mode: async
services:
  - name: "fx-wire"
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency: "currency"
    rules:
      base_currency: "USD"
      fx_rates_to_base:
        USD: "1"
        EUR: %q
      auto_allow_max: 50
      hard_deny_above: 500
      daily_limit: 500
`, upURL.Hostname(), upPort, eurRate)))
		if err != nil {
			t.Fatalf("Parse FX cfg: %v", err)
		}
		return cfg
	}

	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer func() { _ = auditLog.Close() }()

	st, _ := policy.OpenState("")
	cfg1 := makeCfg("1.10")
	_ = st.BindEnforcedSpecs(policy.EnforcedLedgerSpecs(cfg1))
	gate := hitl.NewGate(2*time.Minute, "async", nil)
	defer gate.Close()

	srv := New("127.0.0.1:0", Options{
		Engine:               policy.NewEngine(cfg1, st),
		Secrets:              secrets.NewFromMap(nil),
		Gate:                 gate,
		Audit:                auditLog,
		AllowPrivateUpstream: true,
	})

	// 1. 40 EUR at 1.10 = 44 USD (<= 50 auto_allow) -> ALLOW, audit MUST record ledger_amount_minor=44, ledger_currency="USD", fx_rate="1.10"!
	reqAuto := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/transfer", strings.NewReader(`{"amount":40,"currency":"EUR"}`))
	recAuto := httptest.NewRecorder()
	srv.handlePlainForward(recAuto, reqAuto)
	if recAuto.Code != http.StatusOK {
		t.Fatalf("40 EUR expected 200, got %d %s", recAuto.Code, recAuto.Body.String())
	}

	// 2. 80 EUR at 1.10 = 88 USD (> 50) -> 428 ESCALATE! Operator approves at 1.10.
	reqEsc := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/transfer", strings.NewReader(`{"amount":80,"currency":"EUR"}`))
	recEsc := httptest.NewRecorder()
	srv.handlePlainForward(recEsc, reqEsc)
	if recEsc.Code != http.StatusPreconditionRequired {
		t.Fatalf("80 EUR expected 428, got %d %s", recEsc.Code, recEsc.Body.String())
	}
	var esc struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal(recEsc.Body.Bytes(), &esc)
	if _, err := gate.Approve(esc.ApprovalID, "approved-at-1.10"); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// 3. Hot reload updates EUR rate to 1.50 (now 120 USD!) -> retry with old approval MUST fail 403 INTENT_MISMATCH!
	cfg2 := makeCfg("1.50")
	srv.Reload(policy.NewEngine(cfg2, st), secrets.NewFromMap(nil))
	reqRetry := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/transfer", strings.NewReader(`{"amount":80,"currency":"EUR"}`))
	reqRetry.Header.Set(hitl.ApprovalHeader, esc.ApprovalID)
	recRetry := httptest.NewRecorder()
	srv.handlePlainForward(recRetry, reqRetry)
	if recRetry.Code != http.StatusForbidden || !strings.Contains(recRetry.Body.String(), "INTENT_MISMATCH") {
		t.Fatalf("V030-P2-03 REGRESSION: approval granted at FX 1.10 was reused after FX changed to 1.50! status=%d body=%s", recRetry.Code, recRetry.Body.String())
	}

	_ = auditLog.Close()
	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit.VerifyFile: %v", err)
	}
	rawAudit, _ := os.ReadFile(auditPath)
	for _, want := range []string{`"ledger_amount_minor":44`, `"ledger_currency":"USD"`, `"fx_rate":"1.10"`} {
		if !strings.Contains(string(rawAudit), want) {
			t.Fatalf("V030-P2-03 REGRESSION: audit missing %s:\n%s", want, string(rawAudit))
		}
	}
}

func TestV030P205AndP211RetiredMTLSConnPoolDrainedAndReloadRollback(t *testing.T) {
	tmp := t.TempDir()
	serverCA, serverCert, serverKey, clientCA, c1Cert, c1Key, c2Cert, c2Key, expCert, expKey := generateTestPKI(t, tmp)

	srvCert, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	clientCAPEM, _ := os.ReadFile(clientCA)
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(clientCAPEM)

	var (
		connMu    sync.Mutex
		openConns int
		closedCh  = make(chan struct{}, 8)
	)
	mtlsUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]string{"cn": r.TLS.PeerCertificates[0].Subject.CommonName})
	}))
	mtlsUpstream.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}
	mtlsUpstream.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		connMu.Lock()
		switch st {
		case http.StateNew:
			openConns++
		case http.StateClosed:
			openConns--
			select {
			case closedCh <- struct{}{}:
			default:
			}
		}
		connMu.Unlock()
	}
	mtlsUpstream.StartTLS()
	defer mtlsUpstream.Close()

	upURL, _ := url.Parse(mtlsUpstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	makeCfg := func(certFile, keyFile string) *policy.Config {
		doc := fmt.Sprintf(`version: 1
services:
  - name: "mtls-svc"
    host: "%s"
    port: %d
    path_prefix: "/v1/wire"
    methods: ["POST"]
    tls:
      client_cert_file: %q
      client_key_file: %q
      ca_file: %q
`, upURL.Hostname(), upPort, certFile, keyFile, serverCA)
		cfg, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return cfg
	}

	st, _ := policy.OpenState("")
	cfg1 := makeCfg(c1Cert, c1Key)
	cfg2 := makeCfg(c2Cert, c2Key)
	cfgExpired := makeCfg(expCert, expKey)

	srv := New("127.0.0.1:0", Options{
		Engine:               policy.NewEngine(cfg1, st),
		Secrets:              secrets.NewFromMap(nil),
		AllowPrivateUpstream: true,
	})
	defer func() { _ = srv.Shutdown(t.Context()) }()

	// 1. V030-P2-11: Server.Reload / ReloadValidated with expired mTLS MUST fail AND preserve cfg1!
	if err := srv.ReloadValidated(policy.NewEngine(cfgExpired, st), secrets.NewFromMap(nil)); err == nil {
		t.Fatal("V030-P2-11 REGRESSION: ReloadValidated accepted expired mTLS cert")
	}
	srv.Reload(policy.NewEngine(cfgExpired, st), secrets.NewFromMap(nil))
	if srv.Engine().Config().Services[0].TLS.ClientCertFile != c1Cert {
		t.Fatalf("V030-P2-11 REGRESSION: failed Server.Reload overwrote active runtime!")
	}

	// 2. V030-P2-05: Hold rt1, rotate to rt2 BEFORE rt1 opens its upstream connection,
	// dispatch rt1 (opens a client-v1 idle conn on retired transport), then release rt1
	// and verify the retired client-v1 idle connection closes immediately!
	rt1 := srv.acquireRuntime()
	if err := srv.ReloadValidated(policy.NewEngine(cfg2, st), secrets.NewFromMap(nil)); err != nil {
		srv.releaseRuntime(rt1)
		t.Fatalf("ReloadValidated v2: %v", err)
	}

	req1 := httptest.NewRequest(http.MethodPost, mtlsUpstream.URL+"/v1/wire", strings.NewReader(`{}`))
	rec1 := httptest.NewRecorder()
	var zero [32]byte
	srv.handlePipelineWithRuntime(rec1, req1, upURL.Host, upURL.Hostname(), upPort, true, "", zero, false, rt1)
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), "wirefuse-client-v1") {
		srv.releaseRuntime(rt1)
		t.Fatalf("late rt1 request expected client-v1 200, got %d %s", rec1.Code, rec1.Body.String())
	}
	// Releasing the last holder of retired rt1 MUST drain rt1's newly created idle connection!
	srv.releaseRuntime(rt1)

	select {
	case <-closedCh:
	case <-time.After(1 * time.Second):
		t.Fatal("V030-P2-05 REGRESSION: retired mTLS transport idle connection was not closed after last in-flight holder released")
	}
}

func TestV030P201ProxyPreservesExplicitEmptyQueryAndMatchesHMACWireTarget(t *testing.T) {
	var (
		mu            sync.Mutex
		gotRequestURI string
		gotForceQuery bool
		gotSignature  string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotRequestURI = r.RequestURI
		gotForceQuery = r.URL.ForceQuery
		gotSignature = r.Header.Get("X-Signature")
		mu.Unlock()
		rw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(rw, `{"ok":true}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	cfg, err := policy.Parse([]byte(fmt.Sprintf(`version: 1
secrets:
  HMAC_K:
    from_env: HMAC_K
services:
  - name: "empty-q-sign"
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/pay"
    methods: ["POST"]
    sign:
      type: hmac
      secret: "HMAC_K"
      algorithm: sha256
      encoding: hex
      header: "X-Signature"
      payload_template: "{{method}} {{request_uri}} {{path_and_query}}"
`, upURL.Hostname(), upPort)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	st, _ := policy.OpenState("")
	srv := New("127.0.0.1:0", Options{
		Engine:               policy.NewEngine(cfg, st),
		Secrets:              secrets.NewFromMap(map[string]string{"HMAC_K": "wire-secret"}),
		AllowPrivateUpstream: true,
	})

	// Explicit empty query "/pay?" -> ForceQuery=true, RawQuery=""
	req := httptest.NewRequest(http.MethodPost, upstream.URL+"/pay?", strings.NewReader(`{"ok":true}`))
	if !req.URL.ForceQuery {
		t.Fatal("expected ForceQuery=true on /pay?")
	}
	rec := httptest.NewRecorder()
	srv.handlePlainForward(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d %s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if gotRequestURI != "/pay?" || !gotForceQuery {
		t.Fatalf("V030-P2-01 REGRESSION: proxy dropped explicit empty query separator: requestURI=%q forceQuery=%v", gotRequestURI, gotForceQuery)
	}
	mac := hmac.New(sha256.New, []byte("wire-secret"))
	mac.Write([]byte("POST /pay? /pay?"))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if gotSignature != wantSig {
		t.Fatalf("V030-P2-01 REGRESSION: proxy HMAC signature %q != want %q for wire target %q", gotSignature, wantSig, gotRequestURI)
	}
}
