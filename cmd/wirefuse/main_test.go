package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/1vk3y/wirefuse/internal/hitl"
	"github.com/1vk3y/wirefuse/internal/policy"
)

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	out, _ := io.ReadAll(r)
	_ = r.Close()
	return string(out), runErr
}

func TestRunCAInitAndExportCert(t *testing.T) {
	if err := runCA(nil); err == nil {
		t.Fatal("expected error for missing ca subcommand")
	}
	if err := runCA([]string{"unknown"}); err == nil {
		t.Fatal("expected error for unknown ca subcommand")
	}

	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "private-ca")
	exportPath := filepath.Join(tmp, "public", "ca.crt")

	out, err := captureStdout(t, func() error {
		return runCA([]string{"init", "--ca-dir", caDir, "--export-cert", exportPath})
	})
	if err != nil {
		t.Fatalf("runCA init: %v", err)
	}
	if !strings.Contains(out, "Root CA ready") || !strings.Contains(out, "Exported public CA cert only") {
		t.Fatalf("unexpected stdout: %s", out)
	}

	srcPEM, err := os.ReadFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		t.Fatalf("read src ca.crt: %v", err)
	}
	exportedPEM, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("read exported ca.crt: %v", err)
	}
	if !bytes.Equal(srcPEM, exportedPEM) {
		t.Fatal("exported ca.crt does not match generated ca.crt")
	}
	// Ensure ca.key was NOT copied into the public export directory.
	if _, err := os.Stat(filepath.Join(filepath.Dir(exportPath), "ca.key")); !os.IsNotExist(err) {
		t.Fatalf("ca.key must never appear in public export directory, stat err=%v", err)
	}
}

func TestRunPolicyCheckAllTemplates(t *testing.T) {
	if err := runPolicy(nil); err == nil {
		t.Fatal("expected error for missing policy subcommand")
	}
	if err := runPolicy([]string{"check"}); err == nil {
		t.Fatal("expected error for missing -c flag")
	}

	// Auto-discover ALL example YAML policies so newly added templates are always
	// verified automatically in CI (fixes V030-P3-02).
	var policies []string
	examplesRoot := filepath.Join("..", "..", "examples")
	if err := filepath.WalkDir(examplesRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			policies = append(policies, p)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk examples: %v", err)
	}
	if len(policies) < 9 {
		t.Fatalf("expected at least 9 example policies under examples/, found %d: %v", len(policies), policies)
	}
	for _, p := range policies {
		out, err := captureStdout(t, func() error {
			return runPolicy([]string{"check", "-c", p})
		})
		if err != nil {
			t.Fatalf("runPolicy check %s failed: %v", p, err)
		}
		if !strings.Contains(out, "Policy OK:") {
			t.Fatalf("unexpected policy check output for %s: %s", p, out)
		}
	}
}

func TestRunAuditVerifyAndTamperDetection(t *testing.T) {
	if err := runAudit(nil); err == nil {
		t.Fatal("expected error for missing audit args")
	}
	if err := runAudit([]string{"verify"}); err == nil {
		t.Fatal("expected error for missing audit file path")
	}

	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	l, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	if _, err := l.Record(audit.Event{
		RequestID: "req_cli_1",
		EventType: "POLICY_DECISION",
		Service:   "bank",
		Decision:  "ALLOW",
		Payee:     "vendor_ok",
	}); err != nil {
		t.Fatalf("audit.Record: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("audit.Close: %v", err)
	}

	out, err := captureStdout(t, func() error {
		return runAudit([]string{"verify", auditPath})
	})
	if err != nil {
		t.Fatalf("runAudit verify: %v", err)
	}
	if !strings.Contains(out, "Audit chain OK: 1 records verified") {
		t.Fatalf("unexpected audit verify output: %s", out)
	}

	raw, _ := os.ReadFile(auditPath)
	tampered := bytes.Replace(raw, []byte("vendor_ok"), []byte("vendor_no"), 1)
	tamperedPath := filepath.Join(tmp, "tampered.jsonl")
	_ = os.WriteFile(tamperedPath, tampered, 0o600)
	if err := runAudit([]string{"verify", tamperedPath}); err == nil {
		t.Fatal("expected tampered audit file to fail verification")
	}
}

func TestReadBoundedCLIResponseAndPrintUsage(t *testing.T) {
	// Exact limit passes; +1 byte fails closed.
	exact, err := readBoundedCLIResponse(bytes.NewReader(bytes.Repeat([]byte("a"), 16)), 16)
	if err != nil || len(exact) != 16 {
		t.Fatalf("expected 16 bytes exact, got len=%d err=%v", len(exact), err)
	}
	if _, err := readBoundedCLIResponse(bytes.NewReader(bytes.Repeat([]byte("a"), 17)), 16); err == nil {
		t.Fatal("expected error when response exceeds maxBytes")
	}

	out, _ := captureStdout(t, func() error {
		printUsage()
		return nil
	})
	if !strings.Contains(out, "wirefuse serve") || !strings.Contains(out, "wirefuse audit verify") {
		t.Fatalf("unexpected usage text: %s", out)
	}
	if tok := randomHex(16); len(tok) != 32 {
		t.Fatalf("expected 32 hex chars, got %d", len(tok))
	}
}

func TestRunServeValidationErrors(t *testing.T) {
	tmp := t.TempDir()
	validPolicy := filepath.Join(tmp, "policy.yaml")
	if err := os.WriteFile(validPolicy, []byte(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: demo
    host: "api.example.com"
    port: 443
    path_prefix: "/v1/"
    methods: ["GET"]
`), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	// Missing -c flag
	if err := runServeContext(context.Background(), nil); err == nil {
		t.Fatal("expected error when -c is missing")
	}
	// Missing policy file
	if err := runServeContext(context.Background(), []string{"-c", filepath.Join(tmp, "nope.yaml")}); err == nil {
		t.Fatal("expected error for missing policy file")
	}
	// Telegram chat IDs without token
	if err := runServeContext(context.Background(), []string{
		"-c", validPolicy,
		"--ca-dir", filepath.Join(tmp, "ca1"),
		"--audit", filepath.Join(tmp, "a1.jsonl"),
		"--state", filepath.Join(tmp, "s1.json"),
		"--telegram-chat-ids", "12345",
	}); err == nil || !strings.Contains(err.Error(), "telegram-token") {
		t.Fatalf("expected telegram-token error, got %v", err)
	}
	// Slack channel IDs without bot token
	if err := runServeContext(context.Background(), []string{
		"-c", validPolicy,
		"--ca-dir", filepath.Join(tmp, "ca2"),
		"--audit", filepath.Join(tmp, "a2.jsonl"),
		"--state", filepath.Join(tmp, "s2.json"),
		"--slack-channel-ids", "C12345",
	}); err == nil {
		t.Fatal("expected slack config validation error")
	}
}

func TestRunServeEndToEndLifecycleCLIApprovalAndAudit(t *testing.T) {
	const realSecret = "sk_live_cli_e2e_secret_777777"
	const webhookSecret = "whsec_cli_e2e_hmac"

	// 1. Mock upstream plain-HTTP bank server (testing allow_insecure_http + --allow-private-upstream
	// through the full CLI serve stack without needing custom UpstreamTLSConfig injection).
	var upstreamMu sync.Mutex
	var upstreamCalls int
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realSecret {
			http.Error(rw, `{"error":"bad_auth"}`, http.StatusUnauthorized)
			return
		}
		upstreamMu.Lock()
		upstreamCalls++
		upstreamMu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("X-Echo", r.Header.Get("Authorization"))
		_, _ = io.WriteString(rw, `{"status":"SETTLED","echo":"Bearer `+realSecret+`"}`)
	}))
	defer bankSrv.Close()

	// 2. Mock webhook receiver verifying HMAC-SHA256 signature from WireFuse.
	webhookReceived := make(chan hitl.Ticket, 4)
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-WireFuse-Signature") != wantSig {
			http.Error(rw, "bad sig", http.StatusUnauthorized)
			return
		}
		var tk hitl.Ticket
		if err := json.Unmarshal(body, &tk); err == nil {
			select {
			case webhookReceived <- tk:
			default:
			}
		}
		rw.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	policyYAML := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_ttl: 30s
  approval_mode: hold
secrets:
  BANK_TOKEN:
    from_env: WIREFUSE_TEST_CLI_BANK_TOKEN
services:
  - name: cli-bank
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    inject:
      headers:
        Authorization: "Bearer {{VAULT:BANK_TOKEN}}"
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      payee: "to"
      currency: "currency"
    rules:
      allowed_currencies: ["USD"]
      payee_allowlist: ["vendor_*"]
      unlisted_payee_action: escalate
      auto_allow_max: 10000
      escalate_above: 10000
      hard_deny_above: 5000000
      daily_limit: 100000
`, bankURL.Hostname(), bankPort)
	if err := os.WriteFile(policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	t.Setenv("WIREFUSE_TEST_CLI_BANK_TOKEN", realSecret)
	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	adminBase := "http://" + adminAddr
	const adminToken = "cli-e2e-admin-token"
	caDir := filepath.Join(tmp, "ca")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	statePath := filepath.Join(tmp, "state.json")

	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", adminToken,
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
			"--webhook-url", webhookSrv.URL,
			"--webhook-secret", webhookSecret,
			"--allow-private-upstream",
		})
	}()

	// Wait until admin API is reachable (dedicated non-keepalive client avoids
	// speculative idle StateNew connections delaying http.Server.Shutdown).
	adminClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, adminBase+"/v1/approvals", nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := adminClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Verify /ui HTML console is served on admin server.
	uiResp, err := adminClient.Get(adminBase + "/ui")
	if err != nil {
		serveCancel()
		t.Fatalf("GET /ui: %v", err)
	}
	_, _ = io.Copy(io.Discard, uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		serveCancel()
		t.Fatalf("expected 200 from /ui, got %d", uiResp.StatusCode)
	}

	// Build client routed through WireFuse proxy trusting generated Root CA.
	caPEM, err := os.ReadFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		serveCancel()
		t.Fatalf("read generated ca.crt: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pURL, _ := url.Parse("http://" + proxyAddr)
	agentClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		},
	}

	// Case A: Auto-allow $25 + secret injection + redaction
	respA, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_a","amount":25,"currency":"USD"}`))
	if err != nil {
		serveCancel()
		t.Fatalf("auto-allow request: %v", err)
	}
	bodyA, _ := io.ReadAll(respA.Body)
	_ = respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		serveCancel()
		t.Fatalf("expected 200 auto-allow, got %d: %s", respA.StatusCode, string(bodyA))
	}
	if strings.Contains(string(bodyA), realSecret) || strings.Contains(respA.Header.Get("X-Echo"), realSecret) {
		serveCancel()
		t.Fatalf("secret leaked in CLI e2e response: body=%s hdr=%s", string(bodyA), respA.Header.Get("X-Echo"))
	}

	// Case B: Hold-mode escalation ($250) -> webhook HMAC received -> CLI `approvals` + `approve` -> 200 OK
	holdDone := make(chan int, 1)
	go func() {
		resp, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_new","amount":250,"currency":"USD"}`))
		if err != nil {
			holdDone <- -1
			return
		}
		_ = resp.Body.Close()
		holdDone <- resp.StatusCode
	}()

	var tk hitl.Ticket
	select {
	case tk = <-webhookReceived:
	case <-time.After(5 * time.Second):
		serveCancel()
		t.Fatal("timed out waiting for HMAC-signed webhook notification")
	}

	// Verify CLI `approvals` lists the pending ticket (and rejects wrong token).
	if err := runListApprovals([]string{"--admin", adminBase, "--token", "wrong-token"}); err == nil {
		serveCancel()
		t.Fatal("expected runListApprovals with wrong token to fail")
	}
	listOut, err := captureStdout(t, func() error {
		return runListApprovals([]string{"--admin", adminBase, "--token", adminToken})
	})
	if err != nil || !strings.Contains(listOut, tk.ID) {
		serveCancel()
		t.Fatalf("runListApprovals failed: err=%v out=%s", err, listOut)
	}

	// Approve via CLI `approve` command!
	if err := runApprovalAction("approve", nil); err == nil {
		serveCancel()
		t.Fatal("expected error for missing approval id")
	}
	approveOut, err := captureStdout(t, func() error {
		return runApprovalAction("approve", []string{tk.ID, "--admin", adminBase, "--token", adminToken, "--note", "cli-e2e-ok"})
	})
	if err != nil || !strings.Contains(approveOut, tk.ID) {
		serveCancel()
		t.Fatalf("runApprovalAction approve failed: err=%v out=%s", err, approveOut)
	}

	if stB := <-holdDone; stB != http.StatusOK {
		serveCancel()
		t.Fatalf("expected hold request to complete with 200 after CLI approve, got %d", stB)
	}

	// Case C: Hold-mode escalation ($300) -> denied via CLI `deny` -> 403
	denyDone := make(chan int, 1)
	go func() {
		resp, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_deny","amount":300,"currency":"USD"}`))
		if err != nil {
			denyDone <- -1
			return
		}
		_ = resp.Body.Close()
		denyDone <- resp.StatusCode
	}()

	var tkDeny hitl.Ticket
	select {
	case tkDeny = <-webhookReceived:
	case <-time.After(5 * time.Second):
		serveCancel()
		t.Fatal("timed out waiting for second webhook notification")
	}
	if _, err := captureStdout(t, func() error {
		return runApprovalAction("deny", []string{tkDeny.ID, "--admin", adminBase, "--token", adminToken, "--note", "cli-e2e-deny"})
	}); err != nil {
		serveCancel()
		t.Fatalf("runApprovalAction deny failed: %v", err)
	}
	if stC := <-denyDone; stC != http.StatusForbidden {
		serveCancel()
		t.Fatalf("expected denied hold request to return 403, got %d", stC)
	}

	agentClient.CloseIdleConnections()

	// Graceful shutdown via context cancel.
	serveCancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("runServeContext clean shutdown returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for runServeContext shutdown")
	}

	// Verify audit chain intact after shutdown using CLI `audit verify`.
	auditOut, err := captureStdout(t, func() error {
		return runAudit([]string{"verify", auditPath})
	})
	if err != nil || !strings.Contains(auditOut, "Audit chain OK:") {
		t.Fatalf("post-shutdown audit verify failed: err=%v out=%s", err, auditOut)
	}

	upstreamMu.Lock()
	gotCalls := upstreamCalls
	upstreamMu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("expected exactly 2 upstream calls (auto-allow + approved), got %d", gotCalls)
	}
}

func TestRunServeMountsSlackInteractivityCallbackAndShutsDownCleanly(t *testing.T) {
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: demo
    host: "api.example.com"
    port: 443
    path_prefix: "/v1/"
    methods: ["GET"]
`), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", "slack-test-token",
			"--ca-dir", filepath.Join(tmp, "ca"),
			"--audit", filepath.Join(tmp, "audit.jsonl"),
			"--state", filepath.Join(tmp, "state.json"),
			"--slack-bot-token", "xoxb-test-token",
			"--slack-signing-secret", "test-signing-secret",
			"--slack-channel-ids", "C0123456789",
			"--slack-user-ids", "U0123456789",
		})
	}()

	// Wait until /v1/slack/interactions responds (401 for missing signature proves route is mounted).
	slackProbe := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	var gotStatus int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := slackProbe.Post("http://"+adminAddr+"/v1/slack/interactions", "application/x-www-form-urlencoded", strings.NewReader("payload={}"))
		if err == nil {
			gotStatus = resp.StatusCode
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if gotStatus != http.StatusUnauthorized {
		serveCancel()
		t.Fatalf("expected 401 from unsigned /v1/slack/interactions, got %d", gotStatus)
	}

	serveCancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("clean shutdown with slack callback failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slack-enabled serve shutdown")
	}
}

func TestRunServeV020HealthMetricsShadowAndHotReload(t *testing.T) {
	const (
		secretV1 = "sk_live_v020_secret_v1_111111"
		secretV2 = "sk_live_v020_secret_v2_222222"
	)

	var mu sync.Mutex
	var seenAuths []string
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuths = append(seenAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK","echo":"`+r.Header.Get("Authorization")+`"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	writePolicy := func(enforcement, envName string) {
		yamlDoc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_ttl: 30s
  approval_mode: hold
secrets:
  BANK_TOKEN:
    from_env: %s
services:
  - name: bank-ops
    host: "%s"
    port: %d
    allow_insecure_http: true
    enforcement: %s
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    inject:
      headers:
        Authorization: "Bearer {{VAULT:BANK_TOKEN}}"
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      payee: "to"
    rules:
      payee_denylist: ["attacker_*"]
      auto_allow_max: 10000
      hard_deny_above: 100000
      daily_limit: 50000
`, envName, bankURL.Hostname(), bankPort, enforcement)
		if err := os.WriteFile(policyPath, []byte(yamlDoc), 0o600); err != nil {
			t.Fatalf("write policy: %v", err)
		}
	}

	t.Setenv("WIREFUSE_V020_SECRET_V1", secretV1)
	t.Setenv("WIREFUSE_V020_SECRET_V2", secretV2)
	writePolicy("shadow", "WIREFUSE_V020_SECRET_V1")

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	adminBase := "http://" + adminAddr
	const adminToken = "v020-admin-token"
	auditPath := filepath.Join(tmp, "audit.jsonl")

	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", adminToken,
			"--ca-dir", filepath.Join(tmp, "ca"),
			"--audit", auditPath,
			"--state", filepath.Join(tmp, "state.json"),
			"--allow-private-upstream",
		})
	}()

	// Wait until /healthz and /readyz return 200.
	httpClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(adminBase + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	readyResp, err := httpClient.Get(adminBase + "/readyz")
	if err != nil {
		serveCancel()
		t.Fatalf("GET /readyz: %v", err)
	}
	readyBody, _ := io.ReadAll(readyResp.Body)
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusOK || !strings.Contains(string(readyBody), `"status":"ready"`) {
		serveCancel()
		t.Fatalf("unexpected /readyz: status=%d body=%s", readyResp.StatusCode, string(readyBody))
	}

	pURL, _ := url.Parse("http://" + proxyAddr)
	agentClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(pURL),
		},
	}

	// 1. In shadow mode, $9,999,999 to attacker_1 passes with SHADOW_ALLOW + would=PAYEE_DENIED.
	r1, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"attacker_1","amount":9999999}`))
	if err != nil {
		serveCancel()
		t.Fatalf("shadow post: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK || r1.Header.Get("X-WireFuse-Decision") != "SHADOW_ALLOW" || r1.Header.Get("X-WireFuse-Shadow-Would-Reason") != "PAYEE_DENIED" {
		serveCancel()
		t.Fatalf("unexpected shadow response: status=%d dec=%q would=%q body=%s", r1.StatusCode, r1.Header.Get("X-WireFuse-Decision"), r1.Header.Get("X-WireFuse-Shadow-Would-Reason"), string(b1))
	}

	// 2. Unauthorized reload fails with 401.
	unauthReq, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/policy/reload", nil)
	unauthResp, err := httpClient.Do(unauthReq)
	if err != nil {
		serveCancel()
		t.Fatalf("unauth reload: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		serveCancel()
		t.Fatalf("expected 401 for unauthenticated /v1/policy/reload, got %d", unauthResp.StatusCode)
	}

	// 3. Invalid YAML on disk -> reload fails (400) and keeps previous shadow policy active!
	if err := os.WriteFile(policyPath, []byte("version: 999\ninvalid_field: true\n"), 0o600); err != nil {
		serveCancel()
		t.Fatalf("write invalid policy: %v", err)
	}
	if err := runPolicy([]string{"reload", "--admin", adminBase, "--token", adminToken}); err == nil {
		serveCancel()
		t.Fatal("expected CLI policy reload to fail on invalid YAML")
	}

	// 4. Write valid enforce policy with rotated secret -> hot-reload via CLI `wirefuse policy reload`!
	writePolicy("enforce", "WIREFUSE_V020_SECRET_V2")
	reloadOut, err := captureStdout(t, func() error {
		return runPolicy([]string{"reload", "--admin", adminBase, "--token", adminToken})
	})
	if err != nil || !strings.Contains(reloadOut, `"status":"reloaded"`) {
		serveCancel()
		t.Fatalf("CLI policy reload failed: err=%v out=%s", err, reloadOut)
	}

	// 5. Same attacker request is NOW strictly blocked with 403 PAYEE_DENIED!
	r2, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"attacker_1","amount":9999999}`))
	if err != nil {
		serveCancel()
		t.Fatalf("enforced deny post: %v", err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		serveCancel()
		t.Fatalf("expected 403 after switching shadow->enforce via hot reload, got %d", r2.StatusCode)
	}

	// 6. Legit $50 succeeds using the rotated secretV2!
	r3, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"vendor_ok","amount":50}`))
	if err != nil {
		serveCancel()
		t.Fatalf("enforced allow post: %v", err)
	}
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusOK || strings.Contains(string(b3), secretV2) {
		serveCancel()
		t.Fatalf("unexpected enforced allow response: status=%d body=%s", r3.StatusCode, string(b3))
	}

	// 7. Scrape Prometheus /metrics and verify key gauges & counters!
	mResp, err := httpClient.Get(adminBase + "/metrics")
	if err != nil {
		serveCancel()
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !strings.Contains(mResp.Header.Get("Content-Type"), "text/plain") {
		serveCancel()
		t.Fatalf("unexpected /metrics status=%d ct=%q", mResp.StatusCode, mResp.Header.Get("Content-Type"))
	}
	mStr := string(mBody)
	for _, want := range []string{
		`wirefuse_ledger_broken 0`,
		`wirefuse_audit_broken 0`,
		`wirefuse_shadow_would_total{service="bank-ops",would_decision="deny",would_reason="PAYEE_DENIED"} 1`,
		`wirefuse_requests_total{service="bank-ops",decision="deny",reason="PAYEE_DENIED"} 1`,
		`wirefuse_requests_total{service="bank-ops",decision="allow",reason="POLICY_AUTO_ALLOW"} 1`,
		`wirefuse_policy_reloads_total{result="success"} 1`,
		`wirefuse_policy_reloads_total{result="error"} 1`,
		`wirefuse_daily_spend_minor{service="bank-ops"} 5000`,
		`wirefuse_daily_limit_minor{service="bank-ops"} 50000`,
		`wirefuse_secrets_redacted_total{service="bank-ops"} 2`,
	} {
		if !strings.Contains(mStr, want) {
			serveCancel()
			t.Fatalf("/metrics missing %q\nfull metrics:\n%s", want, mStr)
		}
	}

	agentClient.CloseIdleConnections()
	httpClient.CloseIdleConnections()
	serveCancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serve shutdown")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenAuths) != 2 || seenAuths[0] != "Bearer "+secretV1 || seenAuths[1] != "Bearer "+secretV2 {
		t.Fatalf("expected rotated upstream secrets [v1, v2], got %v", seenAuths)
	}
	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit.VerifyFile after shadow + hot-reload failed: %v", err)
	}
}

func TestV020P002AndP301AndP302ReloadUnitRejectAllowHeadersAndShutdownReload(t *testing.T) {
	inFlightEntered := make(chan struct{})
	releaseInFlight := make(chan struct{})
	var holdNextReq sync.Mutex
	shouldHold := false

	var upstreamCalls int
	var callsMu sync.Mutex
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		holdNextReq.Lock()
		h := shouldHold
		holdNextReq.Unlock()
		if h {
			close(inFlightEntered)
			<-releaseInFlight
		}
		callsMu.Lock()
		upstreamCalls++
		callsMu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	writePolicy := func(scale, minorDigits, dailyLimit int) {
		doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: unit
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: %d
      minor_unit_digits: %d
      currency_default: "USD"
    rules:
      auto_allow_max: %d
      hard_deny_above: %d
      daily_limit: %d
`, bankURL.Hostname(), bankPort, scale, minorDigits, dailyLimit, dailyLimit, dailyLimit)
		if err := os.WriteFile(policyPath, []byte(doc), 0o600); err != nil {
			t.Fatalf("write policy: %v", err)
		}
	}
	// Phase 1: scale=1, daily_limit=100
	writePolicy(1, 0, 100)

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	adminBase := "http://" + adminAddr
	const adminToken = "v020-unit-token"
	auditPath := filepath.Join(tmp, "audit.jsonl")

	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", adminToken,
			"--ca-dir", filepath.Join(tmp, "ca"),
			"--audit", auditPath,
			"--state", filepath.Join(tmp, "state.json"),
			"--allow-private-upstream",
		})
	}()

	httpClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		resp, err := httpClient.Get(adminBase + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// V020-P3-01: verify RFC 9110 Allow headers on 405 responses across all 4 endpoints.
	allowChecks := []struct {
		method    string
		path      string
		wantAllow string
	}{
		{http.MethodPost, "/healthz", "GET, HEAD"},
		{http.MethodPost, "/readyz", "GET, HEAD"},
		{http.MethodPost, "/metrics", "GET, HEAD"},
		{http.MethodGet, "/v1/policy/reload", "POST"},
		{http.MethodHead, "/v1/policy/reload", "POST"},
	}
	for _, ac := range allowChecks {
		req, _ := http.NewRequest(ac.method, adminBase+ac.path, nil)
		resp, err := httpClient.Do(req)
		if err != nil {
			serveCancel()
			t.Fatalf("%s %s: %v", ac.method, ac.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			serveCancel()
			t.Fatalf("%s %s: got %d, want 405", ac.method, ac.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Allow"); got != ac.wantAllow {
			serveCancel()
			t.Fatalf("V020-P3-01 REGRESSION %s %s: Allow=%q, want %q", ac.method, ac.path, got, ac.wantAllow)
		}
		if ac.method == http.MethodHead && len(body) != 0 {
			serveCancel()
			t.Fatalf("HEAD %s 405 must have empty body, got %d bytes", ac.path, len(body))
		}
	}

	pURL, _ := url.Parse("http://" + proxyAddr)
	agentClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			DisableKeepAlives: true,
		},
	}

	// V020-P0-02: Spend 80 under scale=1/limit=100, then attempt hot-reload to scale=100/limit=10000!
	r1, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":80}`))
	if err != nil {
		serveCancel()
		t.Fatalf("first transfer 80: %v", err)
	}
	_, _ = io.Copy(io.Discard, r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		serveCancel()
		t.Fatalf("expected 200 for first 80, got %d", r1.StatusCode)
	}

	writePolicy(100, 2, 10000)
	relReq, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/policy/reload", nil)
	relReq.Header.Set("Authorization", "Bearer "+adminToken)
	relResp, err := httpClient.Do(relReq)
	if err != nil {
		serveCancel()
		t.Fatalf("reload request: %v", err)
	}
	relBody, _ := io.ReadAll(relResp.Body)
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(relBody), "incompatible ledger accounting unit") {
		serveCancel()
		t.Fatalf("V020-P0-02 REGRESSION: unit-changing reload must fail 400, got status=%d body=%s", relResp.StatusCode, string(relBody))
	}

	// Next transfer of 30 MUST still be rejected under the preserved scale=1/limit=100 ledger (80+30 > 100)!
	r2, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":30}`))
	if err != nil {
		serveCancel()
		t.Fatalf("second transfer 30: %v", err)
	}
	_, _ = io.Copy(io.Discard, r2.Body)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		serveCancel()
		t.Fatalf("V020-P0-02 REGRESSION: expected 403 DAILY_LIMIT_EXCEEDED for 30 after rejected unit reload, got %d", r2.StatusCode)
	}

	// V020-P3-02: Start an in-flight request, enter shutdown (readyz -> 503 closing=true),
	// and verify POST /v1/policy/reload returns 503 instead of 200!
	writePolicy(1, 0, 100) // restore valid compatible policy on disk
	holdNextReq.Lock()
	shouldHold = true
	holdNextReq.Unlock()

	inFlightDone := make(chan struct{})
	go func() {
		defer close(inFlightDone)
		resp, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":10}`))
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	<-inFlightEntered

	// Trigger shutdown while proxySrv still has an in-flight request so adminSrv stays up briefly during proxy drain.
	serveCancel()
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		resp, err := httpClient.Get(adminBase + "/readyz")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(b), `"closing":true`) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	shutRelReq, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/policy/reload", nil)
	shutRelReq.Header.Set("Authorization", "Bearer "+adminToken)
	shutRelResp, err := httpClient.Do(shutRelReq)
	if err != nil {
		close(releaseInFlight)
		t.Fatalf("reload during shutdown: %v", err)
	}
	_, _ = io.Copy(io.Discard, shutRelResp.Body)
	_ = shutRelResp.Body.Close()
	if shutRelResp.StatusCode != http.StatusServiceUnavailable {
		close(releaseInFlight)
		t.Fatalf("V020-P3-02 REGRESSION: reload during shutdown returned %d, want 503", shutRelResp.StatusCode)
	}

	close(releaseInFlight)
	<-inFlightDone

	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("shutdown failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for shutdown")
	}

	callsMu.Lock()
	gotCalls := upstreamCalls
	callsMu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("expected exactly 2 upstream calls (80 + 10 in-flight; 30 blocked), got %d", gotCalls)
	}
	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit verify failed: %v", err)
	}
}

// TestV020P002AInFlightRequestAcrossShadowAndRemovalDoubleReload reproduces
// Codex's V020-P0-02-A race over a live HTTP server: an old request captures
// the scale=1 snapshot while still streaming its body (0 entries in ledger),
// two reloads switch via shadow OR service removal into enforce(scale=100),
// and the old request then finishes its body. The stale unit=scale=1 request
// MUST fail closed at the ledger write boundary (503 INCOMPATIBLE_LEDGER_UNIT)
// with zero mixed units written to state.json.
func TestV020P002AInFlightRequestAcrossShadowAndRemovalDoubleReload(t *testing.T) {
	for _, midMode := range []string{"shadow", "remove"} {
		t.Run("Via_"+midMode, func(t *testing.T) {
			var upstreamCalls int
			var callsMu sync.Mutex
			bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				callsMu.Lock()
				upstreamCalls++
				callsMu.Unlock()
				rw.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(rw, `{"status":"OK"}`)
			}))
			defer bankSrv.Close()

			bankURL, _ := url.Parse(bankSrv.URL)
			bankPort, _ := strconv.Atoi(bankURL.Port())

			tmp := t.TempDir()
			policyPath := filepath.Join(tmp, "policy.yaml")
			statePath := filepath.Join(tmp, "state.json")
			auditPath := filepath.Join(tmp, "audit.jsonl")

			writeUnitPolicy := func(enforcement string, scale, limit int, includeSvc bool) {
				var doc string
				if !includeSvc {
					doc = "version: 1\ndefaults:\n  unmatched_host: deny\nservices: []\n"
				} else {
					doc = fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: unit
    host: "%s"
    port: %d
    allow_insecure_http: true
    enforcement: %s
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: %d
      currency_default: "USD"
    rules:
      auto_allow_max: %d
      hard_deny_above: %d
      daily_limit: %d
`, bankURL.Hostname(), bankPort, enforcement, scale, limit, limit, limit)
				}
				if err := os.WriteFile(policyPath, []byte(doc), 0o600); err != nil {
					t.Fatalf("write policy: %v", err)
				}
			}
			writeUnitPolicy("enforce", 1, 100, true)

			proxyAddr := freeLocalAddr(t)
			adminAddr := freeLocalAddr(t)
			adminBase := "http://" + adminAddr
			const adminToken = "v020-p002a-token"

			serveCtx, serveCancel := context.WithCancel(context.Background())
			serveDone := make(chan error, 1)
			go func() {
				serveDone <- runServeContext(serveCtx, []string{
					"-c", policyPath,
					"--listen", proxyAddr,
					"--admin", adminAddr,
					"--admin-token", adminToken,
					"--ca-dir", filepath.Join(tmp, "ca"),
					"--audit", auditPath,
					"--state", statePath,
					"--allow-private-upstream",
				})
			}()

			httpClient := &http.Client{
				Timeout:   3 * time.Second,
				Transport: &http.Transport{DisableKeepAlives: true},
			}
			for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
				resp, err := httpClient.Get(adminBase + "/healthz")
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						// Also verify proxyAddr listener is accepting connections before streaming R1 (fixes V030-P3-01).
						if conn, derr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); derr == nil {
							_ = conn.Close()
							break
						}
					}
				}
				time.Sleep(20 * time.Millisecond)
			}

			reloadNow := func() {
				req, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/policy/reload", nil)
				req.Header.Set("Authorization", "Bearer "+adminToken)
				resp, err := httpClient.Do(req)
				if err != nil {
					serveCancel()
					t.Fatalf("reload: %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					serveCancel()
					t.Fatalf("expected 200 reload, got %d: %s", resp.StatusCode, string(body))
				}
			}

			// Start R1 streaming its body slowly with Expect: 100-continue so
			// handlePipeline deterministically captures the scale=1 snapshot
			// and begins reading r.Body BEFORE Reload #1 & Reload #2 execute (V030-P3-01).
			pr, pw := io.Pipe()
			pURL, _ := url.Parse("http://" + proxyAddr)
			agentClient := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					Proxy:                 http.ProxyURL(pURL),
					DisableKeepAlives:     true,
					ExpectContinueTimeout: 2 * time.Second,
				},
			}

			r1StatusCh := make(chan int, 1)
			r1BodyCh := make(chan string, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodPost, bankSrv.URL+"/v1/transfer", pr)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Expect", "100-continue")
				resp, err := agentClient.Do(req)
				if err != nil {
					r1StatusCh <- -1
					r1BodyCh <- err.Error()
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				r1StatusCh <- resp.StatusCode
				r1BodyCh <- string(b)
			}()

			// Write first chunk once 100-continue confirms proxy entered Stage 1 body read.
			if _, err := pw.Write([]byte(`{"amount":`)); err != nil {
				serveCancel()
				t.Fatalf("pipe write 1: %v (client err=%q)", err, <-r1BodyCh)
			}

			// Reload #1: transition via shadow or service removal (ledger still empty -> 200).
			if midMode == "shadow" {
				writeUnitPolicy("shadow", 1, 100, true)
			} else {
				writeUnitPolicy("enforce", 1, 100, false)
			}
			reloadNow()

			// Reload #2: re-enable enforce under scale=100, daily_limit=10000 (200 -> pins scale=100 in StateStore!).
			writeUnitPolicy("enforce", 100, 10000, true)
			reloadNow()

			// Release R1's body ("80}") -> R1 enters EvaluateRequest under stale scale=1 snapshot!
			_, _ = pw.Write([]byte(`80}`))
			_ = pw.Close()

			st1 := <-r1StatusCh
			b1 := <-r1BodyCh
			if st1 != http.StatusServiceUnavailable || !strings.Contains(b1, "INCOMPATIBLE_LEDGER_UNIT") {
				serveCancel()
				t.Fatalf("V020-P0-02-A REGRESSION (%s): stale in-flight scale=1 request was not rejected! status=%d body=%s", midMode, st1, b1)
			}

			// New request R2 (30 -> 3000 minor under scale=100) succeeds cleanly with pure scale=100 ledger!
			r2, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":30}`))
			if err != nil {
				serveCancel()
				t.Fatalf("R2: %v", err)
			}
			_, _ = io.Copy(io.Discard, r2.Body)
			_ = r2.Body.Close()
			if r2.StatusCode != http.StatusOK {
				serveCancel()
				t.Fatalf("R2 expected 200 under scale=100, got %d", r2.StatusCode)
			}

			serveCancel()
			if err := <-serveDone; err != nil {
				t.Fatalf("shutdown: %v", err)
			}

			callsMu.Lock()
			gotCalls := upstreamCalls
			callsMu.Unlock()
			if gotCalls != 1 {
				t.Fatalf("V020-P0-02-A REGRESSION (%s): expected exactly 1 upstream call (R2 only), got %d", midMode, gotCalls)
			}

			// Verify persisted state.json opens cleanly with scale=100 (zero mixed-unit corruption!).
			verifySt, err := policy.OpenState(statePath)
			if err != nil {
				t.Fatalf("reopen state: %v", err)
			}
			if gotSpend := verifySt.DailySpendSnapshot("unit"); gotSpend != 3000 {
				_ = verifySt.Close()
				t.Fatalf("expected pure scale=100 spend=3000 (not 3080!), got %d", gotSpend)
			}
			_ = verifySt.Close()
		})
	}
}

// TestV020P002BLegacyStateRestartFailClosedAndExplicitMigration reproduces
// Codex's V020-P0-02-B restart scenario: an active untagged v0.1.0 spend entry
// (amount=80, Unit="") MUST fail closed on startup regardless of whether the
// new policy declares scale=100 or scale=1, and can only proceed after an
// explicit --migrate-legacy-state-units attestation that permanently tags the
// persisted entries on disk.
func TestV020P002BLegacyStateRestartFailClosedAndExplicitMigration(t *testing.T) {
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "state.json")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	caDir := filepath.Join(tmp, "ca")

	// Seed a legacy v0.1.0 COMMITTED spend entry (amount=80, Unit="") on disk.
	seedSt, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("seed OpenState: %v", err)
	}
	resID, _, ok, err := seedSt.ReserveDailySpend("unit", "legacy_req_1", 80, 100)
	if err != nil || !ok {
		t.Fatalf("seed reserve: ok=%v err=%v", ok, err)
	}
	if err := seedSt.MarkDispatched("unit", resID); err != nil {
		t.Fatalf("seed dispatch: %v", err)
	}
	if err := seedSt.MarkCommitted("unit", resID); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	if err := seedSt.Close(); err != nil {
		t.Fatalf("seed close: %v", err)
	}

	writeCfg := func(name string, scale, limit int) string {
		p := filepath.Join(tmp, name)
		doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: unit
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: %d
      currency_default: "USD"
    rules:
      auto_allow_max: %d
      hard_deny_above: %d
      daily_limit: %d
`, bankURL.Hostname(), bankPort, scale, limit, limit, limit)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	policyScale1 := writeCfg("policy-scale1.yaml", 1, 100)
	policyScale100 := writeCfg("policy-scale100.yaml", 100, 10000)

	// 1. Default restart with scale=100 MUST fail closed (cannot silently adopt scale=100!).
	if err := runServeContext(context.Background(), []string{
		"-c", policyScale100,
		"--listen", freeLocalAddr(t),
		"--admin", freeLocalAddr(t),
		"--ca-dir", caDir,
		"--audit", auditPath,
		"--state", statePath,
		"--allow-private-upstream",
	}); !errors.Is(err, policy.ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02-B REGRESSION: restart with scale=100 over untagged legacy state must fail with ErrIncompatibleLedgerUnit, got %v", err)
	}

	// 2. Default restart with scale=1 ALSO fails closed until operator explicitly attests --migrate-legacy-state-units!
	if err := runServeContext(context.Background(), []string{
		"-c", policyScale1,
		"--listen", freeLocalAddr(t),
		"--admin", freeLocalAddr(t),
		"--ca-dir", caDir,
		"--audit", auditPath,
		"--state", statePath,
		"--allow-private-upstream",
	}); !errors.Is(err, policy.ErrIncompatibleLedgerUnit) {
		t.Fatalf("V020-P0-02-B REGRESSION: default restart over untagged legacy state must require explicit migration, got %v", err)
	}

	// 3. Explicit --migrate-legacy-state-units with matching scale=1 succeeds, tags disk state, and blocks 30!
	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyScale1,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", "mig-token",
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
			"--allow-private-upstream",
			"--migrate-legacy-state-units",
		})
	}()

	httpClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		resp, err := httpClient.Get("http://" + adminAddr + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	pURL, _ := url.Parse("http://" + proxyAddr)
	agentClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			DisableKeepAlives: true,
		},
	}
	r30, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":30}`))
	if err != nil {
		serveCancel()
		t.Fatalf("post 30: %v", err)
	}
	_, _ = io.Copy(io.Discard, r30.Body)
	_ = r30.Body.Close()
	if r30.StatusCode != http.StatusForbidden {
		serveCancel()
		t.Fatalf("expected 403 DAILY_LIMIT_EXCEEDED for 30 over migrated 80/100 ledger, got %d", r30.StatusCode)
	}

	serveCancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("shutdown after migration: %v", err)
	}

	// 4. Subsequent restart with scale=100 fails closed BOTH without AND with --migrate-legacy-state-units!
	for _, extra := range [][]string{nil, {"--migrate-legacy-state-units"}} {
		args := []string{
			"-c", policyScale100,
			"--listen", freeLocalAddr(t),
			"--admin", freeLocalAddr(t),
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
			"--allow-private-upstream",
		}
		args = append(args, extra...)
		if err := runServeContext(context.Background(), args); !errors.Is(err, policy.ErrIncompatibleLedgerUnit) {
			t.Fatalf("migrated ledger must permanently reject scale=100 restart (extra=%v), got %v", extra, err)
		}
	}

	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit verify after migration failed: %v", err)
	}
}

// TestV020P002B1GlobalLegacyStartupRejectAllConfigs verifies that active
// untagged v0.1.x spend entries ALWAYS fail closed on startup — even when the
// historical service is now configured as shadow, removed from policy.yaml, or
// no longer declares daily_limit — both with and without
// --migrate-legacy-state-units.
func TestV020P002B1GlobalLegacyStartupRejectAllConfigs(t *testing.T) {
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "state.json")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	caDir := filepath.Join(tmp, "ca")

	// Seed an active untagged v0.1.x COMMITTED spend entry for service "legacy-bank".
	seedSt, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("seed OpenState: %v", err)
	}
	resID, _, ok, err := seedSt.ReserveDailySpend("legacy-bank", "legacy_req_1", 80, 100)
	if err != nil || !ok {
		t.Fatalf("seed reserve: ok=%v err=%v", ok, err)
	}
	if err := seedSt.MarkDispatched("legacy-bank", resID); err != nil {
		t.Fatalf("seed dispatch: %v", err)
	}
	if err := seedSt.MarkCommitted("legacy-bank", resID); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	if err := seedSt.Close(); err != nil {
		t.Fatalf("seed close: %v", err)
	}

	configs := map[string]string{
		"shadow_service": fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: legacy-bank
    host: "%s"
    port: %d
    enforcement: shadow
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      daily_limit: 100
`, bankURL.Hostname(), bankPort),
		"removed_service": fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: other-bank
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
`, bankURL.Hostname(), bankPort),
		"no_daily_limit": fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: legacy-bank
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
`, bankURL.Hostname(), bankPort),
	}

	for name, doc := range configs {
		t.Run(name, func(t *testing.T) {
			cfgPath := filepath.Join(tmp, name+".yaml")
			if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			for _, extra := range [][]string{nil, {"--migrate-legacy-state-units"}} {
				args := []string{
					"-c", cfgPath,
					"--listen", freeLocalAddr(t),
					"--admin", freeLocalAddr(t),
					"--ca-dir", caDir,
					"--audit", auditPath,
					"--state", statePath,
					"--allow-private-upstream",
				}
				args = append(args, extra...)
				err := runServeContext(context.Background(), args)
				if !errors.Is(err, policy.ErrIncompatibleLedgerUnit) {
					t.Fatalf("V020-P0-02-B1 REGRESSION (%s, extra=%v): expected ErrIncompatibleLedgerUnit, got %v", name, extra, err)
				}
			}
		})
	}
}

// TestV020P1Final01LegacyMigrationAuditCrashRecoveryAndIdempotency verifies
// crash-safe 2-phase migration audit reconciliation:
//  1. State persisted with PendingMigration, audit write previously failed ->
//     restarting WITHOUT --migrate-legacy-state-units recovers cleanly, writes
//     strictly 1 STATE_LEGACY_UNITS_MIGRATED event carrying pm.ID, and clears
//     PendingMigration.
//  2. State persisted with PendingMigration AND matching audit event ALREADY on
//     disk (crash before ClearPendingMigration) -> restarting does NOT emit a
//     duplicate audit event, clears PendingMigration, and serves traffic.
//  3. Broken/unwritable audit log while PendingMigration exists -> startup
//     fails closed and preserves PendingMigration until audit recovers.
func TestV020P1Final01LegacyMigrationAuditCrashRecoveryAndIdempotency(t *testing.T) {
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	countMigrationAudits := func(t *testing.T, auditPath, wantID string) int {
		t.Helper()
		raw, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit: %v", err)
		}
		count := 0
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var ev audit.Event
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("unmarshal audit line: %v", err)
			}
			if ev.EventType == "STATE_LEGACY_UNITS_MIGRATED" {
				if wantID != "" && ev.RequestID != wantID {
					t.Fatalf("unexpected migration audit RequestID=%q want=%q", ev.RequestID, wantID)
				}
				count++
			}
		}
		return count
	}

	writePolicy := func(t *testing.T, dir string) (string, map[string]string) {
		t.Helper()
		p := filepath.Join(dir, "policy.yaml")
		doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: unit
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
      hard_deny_above: 100
      daily_limit: 100
`, bankURL.Hostname(), bankPort)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatalf("write policy: %v", err)
		}
		cfg, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatalf("parse policy: %v", err)
		}
		return p, policy.EnforcedServiceUnits(cfg)
	}

	seedPendingMigration := func(t *testing.T, statePath string, units map[string]string) *policy.PendingMigration {
		t.Helper()
		st, err := policy.OpenState(statePath)
		if err != nil {
			t.Fatalf("OpenState: %v", err)
		}
		resID, _, ok, err := st.ReserveDailySpend("unit", "legacy_req_1", 80, 100)
		if err != nil || !ok {
			t.Fatalf("reserve: ok=%v err=%v", ok, err)
		}
		if err := st.MarkDispatched("unit", resID); err != nil {
			t.Fatalf("dispatch: %v", err)
		}
		if err := st.MarkCommitted("unit", resID); err != nil {
			t.Fatalf("commit: %v", err)
		}
		// Migrate state WITHOUT clearing PendingMigration (simulates crash or
		// audit write failure right after state persistence).
		pm, err := st.MigrateLegacyUnits(units)
		if err != nil || pm == nil {
			t.Fatalf("MigrateLegacyUnits: pm=%+v err=%v", pm, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close seeded state: %v", err)
		}
		return pm
	}

	startServeAndVerifyReady := func(t *testing.T, policyPath, caDir, auditPath, statePath string) {
		t.Helper()
		proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("pre-bind proxy listener: %v", err)
		}
		adminLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = proxyLn.Close()
			t.Fatalf("pre-bind admin listener: %v", err)
		}
		proxyAddr := proxyLn.Addr().String()
		adminAddr := adminLn.Addr().String()
		serveCtx, serveCancel := context.WithCancel(context.Background())
		serveDone := make(chan error, 1)
		go func() {
			serveDone <- runServeWithHooks(serveCtx, []string{
				"-c", policyPath,
				"--listen", proxyAddr,
				"--admin", adminAddr,
				"--admin-token", "rec-token",
				"--ca-dir", caDir,
				"--audit", auditPath,
				"--state", statePath,
				"--allow-private-upstream",
			}, serveHooks{
				proxyListener: proxyLn,
				adminListener: adminLn,
			})
		}()

		httpClient := &http.Client{
			Timeout:   2 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		ready := false
		for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
			resp, err := httpClient.Get("http://" + adminAddr + "/readyz")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !ready {
			serveCancel()
			t.Fatalf("server did not become ready; err=%v", <-serveDone)
		}

		// Confirm migrated spend (80/100) is enforced: 30 denied, 10 allowed.
		pURL, _ := url.Parse("http://" + proxyAddr)
		agentClient := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(pURL),
				DisableKeepAlives: true,
			},
		}
		r30, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":30}`))
		if err != nil {
			serveCancel()
			t.Fatalf("post 30: %v", err)
		}
		_, _ = io.Copy(io.Discard, r30.Body)
		_ = r30.Body.Close()
		if r30.StatusCode != http.StatusForbidden {
			serveCancel()
			t.Fatalf("expected 403 for 30 over migrated 80/100, got %d", r30.StatusCode)
		}

		serveCancel()
		if err := <-serveDone; err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	}

	t.Run("audit_write_failed_then_recovered_on_restart", func(t *testing.T) {
		tmp := t.TempDir()
		policyPath, units := writePolicy(t, tmp)
		statePath := filepath.Join(tmp, "state.json")
		auditPath := filepath.Join(tmp, "audit.jsonl")
		caDir := filepath.Join(tmp, "ca")

		pm := seedPendingMigration(t, statePath, units)

		// First attempt with an unwritable audit path (a directory) MUST fail
		// closed and preserve PendingMigration on disk!
		badAuditPath := filepath.Join(tmp, "audit-is-a-dir")
		if err := os.MkdirAll(badAuditPath, 0o700); err != nil {
			t.Fatalf("mkdir bad audit: %v", err)
		}
		if err := runServeContext(context.Background(), []string{
			"-c", policyPath,
			"--listen", freeLocalAddr(t),
			"--admin", freeLocalAddr(t),
			"--ca-dir", caDir,
			"--audit", badAuditPath,
			"--state", statePath,
			"--allow-private-upstream",
		}); err == nil {
			t.Fatal("expected startup failure when audit path is unwritable")
		}
		checkSt, err := policy.OpenState(statePath)
		if err != nil {
			t.Fatalf("reopen state after failed audit: %v", err)
		}
		if checkSt.PendingMigration() == nil || checkSt.PendingMigration().ID != pm.ID {
			_ = checkSt.Close()
			t.Fatalf("PendingMigration should remain intact after failed startup, got %+v", checkSt.PendingMigration())
		}
		_ = checkSt.Close()

		// Now restart with healthy audit path WITHOUT --migrate-legacy-state-units:
		// startup MUST reconcile the missing audit event and clear PendingMigration!
		startServeAndVerifyReady(t, policyPath, caDir, auditPath, statePath)

		if _, err := audit.VerifyFile(auditPath); err != nil {
			t.Fatalf("audit.VerifyFile: %v", err)
		}
		if got := countMigrationAudits(t, auditPath, pm.ID); got != 1 {
			t.Fatalf("V020-P1-FINAL-01 REGRESSION: expected strictly 1 STATE_LEGACY_UNITS_MIGRATED event, got %d", got)
		}
		afterSt, err := policy.OpenState(statePath)
		if err != nil {
			t.Fatalf("reopen state after recovery: %v", err)
		}
		defer func() { _ = afterSt.Close() }()
		if afterSt.PendingMigration() != nil {
			t.Fatalf("PendingMigration was not cleared after recovery: %+v", afterSt.PendingMigration())
		}
	})

	t.Run("crash_after_audit_before_clear_is_idempotent", func(t *testing.T) {
		tmp := t.TempDir()
		policyPath, units := writePolicy(t, tmp)
		statePath := filepath.Join(tmp, "state.json")
		auditPath := filepath.Join(tmp, "audit.jsonl")
		caDir := filepath.Join(tmp, "ca")

		pm := seedPendingMigration(t, statePath, units)

		// Pre-record the matching migration audit event (simulating crash right
		// after auditLog.Record succeeded and before ClearPendingMigration ran).
		al, err := audit.Open(auditPath)
		if err != nil {
			t.Fatalf("open audit: %v", err)
		}
		if _, err := al.Record(audit.Event{
			RequestID: pm.ID,
			EventType: "STATE_LEGACY_UNITS_MIGRATED",
			Decision:  "ALLOW",
			Reason:    "EXPLICIT_UNIT_MIGRATION",
			Note:      fmt.Sprintf("migration_id=%s migrated=%d", pm.ID, pm.Migrated),
		}); err != nil {
			t.Fatalf("pre-record audit: %v", err)
		}
		if err := al.Close(); err != nil {
			t.Fatalf("close audit: %v", err)
		}

		// Restart -> MUST NOT duplicate audit event, MUST clear PendingMigration!
		startServeAndVerifyReady(t, policyPath, caDir, auditPath, statePath)

		if _, err := audit.VerifyFile(auditPath); err != nil {
			t.Fatalf("audit.VerifyFile: %v", err)
		}
		if got := countMigrationAudits(t, auditPath, pm.ID); got != 1 {
			t.Fatalf("V020-P1-FINAL-01 REGRESSION: expected strictly 1 idempotent migration audit event (no duplicate), got %d", got)
		}
		afterSt, err := policy.OpenState(statePath)
		if err != nil {
			t.Fatalf("reopen state: %v", err)
		}
		defer func() { _ = afterSt.Close() }()
		if afterSt.PendingMigration() != nil {
			t.Fatalf("PendingMigration was not cleared on idempotent restart: %+v", afterSt.PendingMigration())
		}
	})
}

// TestV030RunServeMultiAgentMetricsAndMTLSReloadFailClosed verifies end-to-end
// v0.3.0 runServeContext orchestration: multi-agent Proxy-Authorization,
// per-agent /metrics gauges & counters, fail-closed hot reload when duplicate
// agent tokens or invalid mTLS configs are introduced, and clean audit chain.
func TestV030RunServeMultiAgentMetricsAndMTLSReloadFailClosed(t *testing.T) {
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			http.Error(rw, "leaked Proxy-Authorization", http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	statePath := filepath.Join(tmp, "state.json")
	caDir := filepath.Join(tmp, "ca")

	t.Setenv("WF_V030_TOK_A", "v030-alpha-secret")
	t.Setenv("WF_V030_TOK_B", "v030-beta-secret")

	validYAML := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
secrets:
  TOK_A:
    from_env: WF_V030_TOK_A
  TOK_B:
    from_env: WF_V030_TOK_B
agents:
  - id: "bot-a"
    token_secret: "TOK_A"
  - id: "bot-b"
    token_secret: "TOK_B"
services:
  - name: "bank"
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
      hard_deny_above: 100
      daily_limit: 100
`, bankURL.Hostname(), bankPort)
	if err := os.WriteFile(policyPath, []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	adminBase := "http://" + adminAddr
	const adminTok = "v030-admin-tok"

	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", adminTok,
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
			"--allow-private-upstream",
		})
	}()

	httpClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		resp, err := httpClient.Get(adminBase + "/readyz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. Unauthenticated plain-HTTP proxy call -> 407!
	pUnauth, _ := url.Parse("http://" + proxyAddr)
	unauthClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pUnauth), DisableKeepAlives: true},
	}
	r407, err := unauthClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":10}`))
	if err != nil || r407.StatusCode != http.StatusProxyAuthRequired {
		serveCancel()
		t.Fatalf("expected 407 for unauthenticated agent, resp=%v err=%v", r407, err)
	}
	_, _ = io.Copy(io.Discard, r407.Body)
	_ = r407.Body.Close()

	// 2. Authenticated bot-a -> 200 OK (spends 40 under bank|agent=bot-a)!
	pAuthA, _ := url.Parse("http://bot-a:v030-alpha-secret@" + proxyAddr)
	clientA := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pAuthA), DisableKeepAlives: true},
	}
	r200, err := clientA.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":40}`))
	if err != nil || r200.StatusCode != http.StatusOK {
		serveCancel()
		t.Fatalf("bot-a expected 200, resp=%v err=%v", r200, err)
	}
	_, _ = io.Copy(io.Discard, r200.Body)
	_ = r200.Body.Close()

	// 3. Hot reload with broken mTLS file path MUST fail (400) and keep previous policy alive!
	badMTLSYAML := fmt.Sprintf(`version: 1
services:
  - name: "bank-mtls"
    host: "%s"
    port: %d
    methods: ["POST"]
    tls:
      client_cert_file: "/nonexistent/client.crt"
      client_key_file: "/nonexistent/client.key"
`, bankURL.Hostname(), bankPort)
	if err := os.WriteFile(policyPath, []byte(badMTLSYAML), 0o600); err != nil {
		serveCancel()
		t.Fatalf("write bad mTLS policy: %v", err)
	}
	if err := runPolicy([]string{"reload", "--admin", adminBase, "--token", adminTok}); err == nil {
		serveCancel()
		t.Fatal("expected hot reload to fail on nonexistent mTLS key/cert")
	}

	// 3b. Hot reload with duplicate agent tokens MUST fail (400) and keep previous policy alive (V030-P3-02)!
	dupTokYAML := fmt.Sprintf(`version: 1
secrets:
  TOK_A:
    from_env: WF_V030_TOK_A
agents:
  - id: "bot-a"
    token_secret: "TOK_A"
  - id: "bot-dup"
    token_secret: "TOK_A"
services:
  - name: "bank"
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
`, bankURL.Hostname(), bankPort)
	if err := os.WriteFile(policyPath, []byte(dupTokYAML), 0o600); err != nil {
		serveCancel()
		t.Fatalf("write dup token policy: %v", err)
	}
	if err := runPolicy([]string{"reload", "--admin", adminBase, "--token", adminTok}); err == nil {
		serveCancel()
		t.Fatal("expected hot reload to fail on duplicate agent tokens")
	}

	// Verify previous policy is STILL active: bot-a can spend 60 more (40+60=100), then 1 fails 403!
	r60, err := clientA.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":60}`))
	if err != nil || r60.StatusCode != http.StatusOK {
		serveCancel()
		t.Fatalf("previous policy did not survive failed reloads: resp=%v err=%v", r60, err)
	}
	_, _ = io.Copy(io.Discard, r60.Body)
	_ = r60.Body.Close()

	r1Over, err := clientA.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":1}`))
	if err != nil || r1Over.StatusCode != http.StatusForbidden {
		serveCancel()
		t.Fatalf("expected 403 DAILY_LIMIT_EXCEEDED after 100/100, resp=%v err=%v", r1Over, err)
	}
	_, _ = io.Copy(io.Discard, r1Over.Body)
	_ = r1Over.Body.Close()

	// 4. Verify /metrics exposes accurate service total (100, NOT 0!), multi-agent
	// requests, proxy auth failures, and per-agent daily spend (currency="")!
	mResp, err := httpClient.Get(adminBase + "/metrics")
	if err != nil {
		serveCancel()
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mStr := string(mBody)
	for _, want := range []string{
		`wirefuse_proxy_auth_failures_total{reason="PROXY_AUTH_REQUIRED"} 1`,
		`wirefuse_agent_requests_total{agent="bot-a",service="bank",decision="allow",reason="POLICY_AUTO_ALLOW"} 2`,
		`wirefuse_daily_spend_minor{service="bank"} 100`,
		`wirefuse_agent_daily_spend_minor{agent="bot-a",service="bank",currency=""} 100`,
		`wirefuse_policy_reloads_total{result="error"} 2`,
	} {
		if !strings.Contains(mStr, want) {
			serveCancel()
			t.Fatalf("/metrics missing %q\nfull metrics:\n%s", want, mStr)
		}
	}

	serveCancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit.VerifyFile: %v", err)
	}
}

// TestV030P001EndToEndInFlightCurrencySchemaHotReload reproduces Codex's Round 1
// P0 across BOTH directions (single->currency_limits AND currency_limits->single)
// over real runServeContext + HTTP proxy + Admin reload API, asserting that the
// stale in-flight request returns 503 INCOMPATIBLE_LEDGER_UNIT (0 upstream calls),
// total upstream spend stays <= 100, and the persisted ledger cleanly reopens!
func TestV030P001EndToEndInFlightCurrencySchemaHotReload(t *testing.T) {
	directions := []struct {
		name      string
		startMode string
		endMode   string
	}{
		{"single_to_currency_limits", "single", "per_currency"},
		{"currency_limits_to_single", "per_currency", "single"},
	}

	for _, dir := range directions {
		t.Run(dir.name, func(t *testing.T) {
			var upstreamCalls int
			var callsMu sync.Mutex
			bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				callsMu.Lock()
				upstreamCalls++
				callsMu.Unlock()
				rw.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(rw, `{"status":"OK"}`)
			}))
			defer bankSrv.Close()
			bankURL, _ := url.Parse(bankSrv.URL)
			bankPort, _ := strconv.Atoi(bankURL.Port())

			tmp := t.TempDir()
			policyPath := filepath.Join(tmp, "policy.yaml")
			statePath := filepath.Join(tmp, "state.json")
			auditPath := filepath.Join(tmp, "audit.jsonl")
			caDir := filepath.Join(tmp, "ca")

			writeMode := func(mode string) {
				var rulesBlock string
				if mode == "single" {
					rulesBlock = `      allowed_currencies: ["USD"]
      daily_limit: 100
      auto_allow_max: 100
      hard_deny_above: 100`
				} else {
					rulesBlock = `      currency_limits:
        USD:
          daily_limit: 100
          auto_allow_max: 100
          hard_deny_above: 100`
				}
				doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: orders
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/orders"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency: "currency"
    rules:
%s
`, bankURL.Hostname(), bankPort, rulesBlock)
				if err := os.WriteFile(policyPath, []byte(doc), 0o600); err != nil {
					t.Fatalf("write policy: %v", err)
				}
			}

			writeMode(dir.startMode)
			proxyAddr := freeLocalAddr(t)
			adminAddr := freeLocalAddr(t)
			adminBase := "http://" + adminAddr
			const adminTok = "p001-token"

			serveCtx, serveCancel := context.WithCancel(context.Background())
			serveDone := make(chan error, 1)
			go func() {
				serveDone <- runServeContext(serveCtx, []string{
					"-c", policyPath,
					"--listen", proxyAddr,
					"--admin", adminAddr,
					"--admin-token", adminTok,
					"--ca-dir", caDir,
					"--audit", auditPath,
					"--state", statePath,
					"--allow-private-upstream",
				})
			}()

			httpClient := &http.Client{
				Timeout:   3 * time.Second,
				Transport: &http.Transport{DisableKeepAlives: true},
			}
			for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
				resp, err := httpClient.Get(adminBase + "/healthz")
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						if conn, derr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); derr == nil {
							_ = conn.Close()
							break
						}
					}
				}
				time.Sleep(20 * time.Millisecond)
			}

			// Start stale in-flight request R1 with Expect: 100-continue so it
			// captures startMode snapshot before reload executes.
			pr, pw := io.Pipe()
			pURL, _ := url.Parse("http://" + proxyAddr)
			agentClient := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					Proxy:                 http.ProxyURL(pURL),
					DisableKeepAlives:     true,
					ExpectContinueTimeout: 2 * time.Second,
				},
			}
			r1Status := make(chan int, 1)
			r1Body := make(chan string, 1)
			go func() {
				req, _ := http.NewRequest(http.MethodPost, bankSrv.URL+"/v1/orders", pr)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Expect", "100-continue")
				resp, err := agentClient.Do(req)
				if err != nil {
					r1Status <- -1
					r1Body <- err.Error()
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				r1Status <- resp.StatusCode
				r1Body <- string(b)
			}()

			if _, err := pw.Write([]byte(`{"amount":80,`)); err != nil {
				serveCancel()
				t.Fatalf("pipe write 1: %v (client err=%q)", err, <-r1Body)
			}

			// Reload to endMode while ledger is empty -> succeeds (200) and binds new mode!
			writeMode(dir.endMode)
			reloadReq, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/policy/reload", nil)
			reloadReq.Header.Set("Authorization", "Bearer "+adminTok)
			reloadResp, err := httpClient.Do(reloadReq)
			if err != nil || reloadResp.StatusCode != http.StatusOK {
				serveCancel()
				t.Fatalf("reload failed: resp=%v err=%v", reloadResp, err)
			}
			_, _ = io.Copy(io.Discard, reloadResp.Body)
			_ = reloadResp.Body.Close()

			// Finish R1's body -> MUST be rejected with 503 INCOMPATIBLE_LEDGER_UNIT!
			_, _ = pw.Write([]byte(`"currency":"USD"}`))
			_ = pw.Close()

			st1 := <-r1Status
			b1 := <-r1Body
			if st1 != http.StatusServiceUnavailable || !strings.Contains(b1, "INCOMPATIBLE_LEDGER_UNIT") {
				serveCancel()
				t.Fatalf("V030-P0-01 REGRESSION (%s): stale request was NOT rejected! status=%d body=%s", dir.name, st1, b1)
			}

			// New request R2 (30 USD under endMode) succeeds!
			r2, err := agentClient.Post(bankSrv.URL+"/v1/orders", "application/json", strings.NewReader(`{"amount":30,"currency":"USD"}`))
			if err != nil || r2.StatusCode != http.StatusOK {
				serveCancel()
				t.Fatalf("R2 failed: resp=%v err=%v", r2, err)
			}
			_, _ = io.Copy(io.Discard, r2.Body)
			_ = r2.Body.Close()

			serveCancel()
			if err := <-serveDone; err != nil {
				t.Fatalf("shutdown: %v", err)
			}

			callsMu.Lock()
			gotCalls := upstreamCalls
			callsMu.Unlock()
			if gotCalls != 1 {
				t.Fatalf("V030-P0-01 REGRESSION (%s): expected exactly 1 upstream call (R2 only), got %d", dir.name, gotCalls)
			}

			// Verify persisted ledger cleanly rebinds under endMode on restart!
			finalCfg, err := policy.LoadFile(policyPath)
			if err != nil {
				t.Fatalf("reload final policy: %v", err)
			}
			reopened, err := policy.OpenState(statePath)
			if err != nil {
				t.Fatalf("reopen state: %v", err)
			}
			defer func() { _ = reopened.Close() }()
			if err := reopened.BindEnforcedSpecs(policy.EnforcedLedgerSpecs(finalCfg)); err != nil {
				t.Fatalf("V030-P0-01 REGRESSION (%s): persisted state cannot rebind endMode on restart: %v", dir.name, err)
			}
		})
	}
}

// TestV030P206RepeatedFailedStartupNoWorkerLeak verifies that repeated failed
// runServeContext startups across all four early-exit failure points (missing
// mTLS files, duplicate agent tokens, Slack-only invalid config, and
// Telegram-initialized followed by Slack-failed) leak zero Gate notification
// or Telegram/Slack Bot background goroutines.
func TestV030P206RepeatedFailedStartupNoWorkerLeak(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")

	badMTLS := filepath.Join(tmp, "bad-mtls.yaml")
	if err := os.WriteFile(badMTLS, []byte(`version: 1
services:
  - name: "bad-mtls"
    host: "api.bank.example.com"
    port: 443
    methods: ["POST"]
    tls:
      client_cert_file: "/nonexistent/client.crt"
      client_key_file: "/nonexistent/client.key"
`), 0o600); err != nil {
		t.Fatalf("write bad-mtls: %v", err)
	}

	dupAgents := filepath.Join(tmp, "dup-agents.yaml")
	t.Setenv("WF_P206_DUP_TOK", "shared-duplicate-token")
	if err := os.WriteFile(dupAgents, []byte(`version: 1
secrets:
  T1:
    from_env: WF_P206_DUP_TOK
  T2:
    from_env: WF_P206_DUP_TOK
agents:
  - id: "bot-1"
    token_secret: "T1"
  - id: "bot-2"
    token_secret: "T2"
services:
  - name: "svc"
    host: "api.bank.example.com"
    port: 443
    methods: ["POST"]
`), 0o600); err != nil {
		t.Fatalf("write dup-agents: %v", err)
	}

	validPolicy := filepath.Join(tmp, "valid.yaml")
	if err := os.WriteFile(validPolicy, []byte(`version: 1
services:
  - name: "svc"
    host: "api.bank.example.com"
    port: 443
    methods: ["POST"]
`), 0o600); err != nil {
		t.Fatalf("write valid: %v", err)
	}

	countFrames := func() (notify, tgSync, tgFlush int) {
		buf := make([]byte, 2<<20)
		n := runtime.Stack(buf, true)
		stack := string(buf[:n])
		return strings.Count(stack, "notifyWorker("),
			strings.Count(stack, "cardSyncLoop("),
			strings.Count(stack, "deferredFlushLoop(")
	}

	scenarios := []struct {
		name string
		args []string
	}{
		{
			name: "missing_mtls",
			args: []string{"-c", badMTLS},
		},
		{
			name: "duplicate_agent_token",
			args: []string{"-c", dupAgents},
		},
		{
			name: "slack_only_invalid",
			args: []string{"-c", validPolicy, "--slack-bot-token", "xoxb-incomplete"},
		},
		{
			name: "telegram_ok_then_slack_invalid",
			args: []string{
				"-c", validPolicy,
				"--telegram-token", "123456:TESTTOKEN",
				"--telegram-chat-ids", "11111",
				"--slack-bot-token", "xoxb-incomplete",
			},
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			bNotify, bSync, bFlush := countFrames()
			for i := 0; i < 20; i++ {
				runArgs := append([]string(nil), sc.args...)
				runArgs = append(runArgs,
					"--listen", freeLocalAddr(t),
					"--admin", freeLocalAddr(t),
					"--ca-dir", caDir,
					"--audit", filepath.Join(tmp, sc.name+"-audit.jsonl"),
					"--state", filepath.Join(tmp, sc.name+"-state.json"),
				)
				if err := runServeContext(context.Background(), runArgs); err == nil {
					t.Fatalf("scenario %s iteration %d unexpectedly succeeded", sc.name, i)
				}
			}
			// Allow brief scheduler yield for closed workers to unwind stacks.
			var aNotify, aSync, aFlush int
			for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
				aNotify, aSync, aFlush = countFrames()
				if aNotify <= bNotify && aSync <= bSync && aFlush <= bFlush {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if aNotify > bNotify || aSync > bSync || aFlush > bFlush {
				t.Fatalf("V030-P2-06 REGRESSION (%s): leaked goroutines after 20 failed startups: notify %d->%d, tgCardSync %d->%d, tgDeferredFlush %d->%d",
					sc.name, bNotify, aNotify, bSync, aSync, bFlush, aFlush)
			}
		})
	}
}

// TestV030P104RunServeMixedMigrationPreflightZeroSideEffects verifies at the
// real CLI startup layer that --migrate-legacy-state-units leaves state.json
// byte-for-byte unchanged and emits zero STATE_LEGACY_UNITS_MIGRATED audit
// records when another service in the ledger has an incompatible tagged scope.
func TestV030P104RunServeMixedMigrationPreflightZeroSideEffects(t *testing.T) {
	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "state.json")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	caDir := filepath.Join(tmp, "ca")
	policyPath := filepath.Join(tmp, "policy.yaml")

	now := time.Now().UnixNano()
	rawState := fmt.Sprintf(`{
  "version": 2,
  "spends": {
    "legacy-svc": [{"id":"l1","status":"committed","ts":%d,"committed_at":%d,"amount_minor":50}],
    "cur-svc": [{"id":"c1","status":"committed","ts":%d,"committed_at":%d,"amount_minor":80,"unit":"fmt=json|amt=amount|scale=1|cur=currency|curdef=USD"}]
  }
}`, now, now, now, now)
	if err := os.WriteFile(statePath, []byte(rawState), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	beforeBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read before state: %v", err)
	}

	polDoc := `version: 1
services:
  - name: "legacy-svc"
    host: "legacy.example.com"
    port: 443
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      daily_limit: 100
  - name: "cur-svc"
    host: "cur.example.com"
    port: 443
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency: "currency"
    rules:
      currency_limits:
        USD:
          daily_limit: 100
`
	if err := os.WriteFile(policyPath, []byte(polDoc), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	err = runServeContext(context.Background(), []string{
		"-c", policyPath,
		"--listen", freeLocalAddr(t),
		"--admin", freeLocalAddr(t),
		"--ca-dir", caDir,
		"--audit", auditPath,
		"--state", statePath,
		"--migrate-legacy-state-units",
	})
	if !errors.Is(err, policy.ErrIncompatibleLedgerUnit) {
		t.Fatalf("V030-P1-04 REGRESSION: expected ErrIncompatibleLedgerUnit, got %v", err)
	}

	afterBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read after state: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("V030-P1-04 REGRESSION: failed CLI migration modified state.json!\nbefore:\n%s\nafter:\n%s", beforeBytes, afterBytes)
	}
	if auditBytes, err := os.ReadFile(auditPath); err == nil && strings.Contains(string(auditBytes), "STATE_LEGACY_UNITS_MIGRATED") {
		t.Fatalf("V030-P1-04 REGRESSION: failed CLI migration emitted audit event:\n%s", auditBytes)
	}
}

// TestV030P203RunServeFXFullLifecycleAuditAttribution verifies end-to-end across
// real runServeContext + proxy + admin API + hot reload that EVERY amount-bearing
// FX audit event (APPROVAL_CREATED, APPROVAL_APPROVED, APPROVAL_CANCELLED,
// REQUEST_ESCALATED, REQUEST_DENIED, REQUEST_ALLOWED) records its exact
// point-in-time ledger_amount_minor, ledger_currency, and fx_rate snapshot.
func TestV030P203RunServeFXFullLifecycleAuditAttribution(t *testing.T) {
	var (
		upMu    sync.Mutex
		upCalls int
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		upMu.Lock()
		upCalls++
		upMu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"SETTLED"}`)
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	upPort, _ := strconv.Atoi(upURL.Port())

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "fx-policy.yaml")
	statePath := filepath.Join(tmp, "state.json")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	caDir := filepath.Join(tmp, "ca")

	writeFXPolicy := func(eurRate string) {
		doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
  approval_mode: async
  approval_ttl: 5m
services:
  - name: "fx-pay"
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/pay"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency: "currency"
    rules:
      allowed_currencies: ["USD", "EUR"]
      base_currency: "USD"
      fx_rates_to_base:
        USD: "1"
        EUR: %q
      auto_allow_max: 50
      escalate_above: 50
      hard_deny_above: 200
      daily_limit: 300
`, upURL.Hostname(), upPort, eurRate)
		if err := os.WriteFile(policyPath, []byte(doc), 0o600); err != nil {
			t.Fatalf("write fx policy: %v", err)
		}
	}
	writeFXPolicy("1.10")

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	adminBase := "http://" + adminAddr
	const adminTok = "fx-e2e-token"

	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", adminTok,
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
			"--allow-private-upstream",
		})
	}()

	httpClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		if resp, err := httpClient.Get(adminBase + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		if conn, err := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	pURL, _ := url.Parse("http://" + proxyAddr)
	agentClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pURL), DisableKeepAlives: true},
	}

	postPay := func(body, approvalID string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1/pay", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if approvalID != "" {
			req.Header.Set(hitl.ApprovalHeader, approvalID)
		}
		resp, err := agentClient.Do(req)
		if err != nil {
			t.Fatalf("postPay: %v", err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	approveTicket := func(id string) {
		req, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/approvals/"+id+"/approve", strings.NewReader(`{"note":"ok"}`))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		resp, err := httpClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("approve %s: resp=%v err=%v", id, resp, err)
		}
		_ = resp.Body.Close()
	}

	// 1. 80 EUR @ 1.10 -> 428 (88 USD) -> approve at 1.10
	st1, out1 := postPay(`{"amount":80,"currency":"EUR"}`, "")
	if st1 != http.StatusPreconditionRequired {
		t.Fatalf("80 EUR @ 1.10 expected 428, got %d %v", st1, out1)
	}
	oldTicketID, _ := out1["approval_id"].(string)
	approveTicket(oldTicketID)

	// 2. Hot reload EUR -> 1.50; retry with old ticket -> 403 INTENT_MISMATCH (120 USD)
	writeFXPolicy("1.50")
	relReq, _ := http.NewRequest(http.MethodPost, adminBase+"/v1/policy/reload", nil)
	relReq.Header.Set("Authorization", "Bearer "+adminTok)
	relResp, err := httpClient.Do(relReq)
	if err != nil || relResp.StatusCode != http.StatusOK {
		t.Fatalf("reload 1.50: resp=%v err=%v", relResp, err)
	}
	_ = relResp.Body.Close()

	stMismatch, outMismatch := postPay(`{"amount":80,"currency":"EUR"}`, oldTicketID)
	if stMismatch != http.StatusForbidden || outMismatch["error"] != "INTENT_MISMATCH" {
		t.Fatalf("old ticket after FX change expected 403 INTENT_MISMATCH, got %d %v", stMismatch, outMismatch)
	}

	// 3. Re-submit 80 EUR @ 1.50 -> 428 -> approve -> retry -> 200 (120 USD settled)
	st2, out2 := postPay(`{"amount":80,"currency":"EUR"}`, "")
	if st2 != http.StatusPreconditionRequired {
		t.Fatalf("80 EUR @ 1.50 expected 428, got %d %v", st2, out2)
	}
	newTicketID, _ := out2["approval_id"].(string)
	approveTicket(newTicketID)
	st2OK, _ := postPay(`{"amount":80,"currency":"EUR"}`, newTicketID)
	if st2OK != http.StatusOK {
		t.Fatalf("80 EUR @ 1.50 approved retry expected 200, got %d", st2OK)
	}

	// 4. 40 EUR @ 1.50 (60 USD) -> 428 left pending (cancelled on shutdown), 20 EUR @ 1.50 (30 USD) -> 200 auto-allow
	if st40, _ := postPay(`{"amount":40,"currency":"EUR"}`, ""); st40 != http.StatusPreconditionRequired {
		t.Fatalf("40 EUR @ 1.50 expected 428, got %d", st40)
	}
	if st20, _ := postPay(`{"amount":20,"currency":"EUR"}`, ""); st20 != http.StatusOK {
		t.Fatalf("20 EUR @ 1.50 expected 200, got %d", st20)
	}

	// 5. 150 EUR @ 1.50 (225 USD > 200 hard_deny) & 120 EUR @ 1.50 (180 USD + 150 > 300 daily_limit) -> both 403!
	if st150, out150 := postPay(`{"amount":150,"currency":"EUR"}`, ""); st150 != http.StatusForbidden || out150["error"] != "HARD_AMOUNT_LIMIT_EXCEEDED" {
		t.Fatalf("150 EUR expected 403 HARD_AMOUNT_LIMIT_EXCEEDED, got %d %v", st150, out150)
	}
	if st120, out120 := postPay(`{"amount":120,"currency":"EUR"}`, ""); st120 != http.StatusForbidden || out120["error"] != "DAILY_LIMIT_EXCEEDED" {
		t.Fatalf("120 EUR expected 403 DAILY_LIMIT_EXCEEDED, got %d %v", st120, out120)
	}

	serveCancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("runServeContext shutdown: %v", err)
	}

	upMu.Lock()
	gotUp := upCalls
	upMu.Unlock()
	if gotUp != 2 {
		t.Fatalf("expected 2 upstream executions (80 EUR + 20 EUR), got %d", gotUp)
	}

	reopened, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if got := reopened.DailySpendSnapshot("fx-pay"); got != 150 {
		t.Fatalf("reopened fx-pay balance=%d, want 150 (120+30)", got)
	}

	if _, err := audit.VerifyFile(auditPath); err != nil {
		t.Fatalf("audit.VerifyFile: %v", err)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	amountEvents := 0
	seenEvents := make(map[string]int)
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit line: %v", err)
		}
		if ev.AmountMinor == nil {
			continue
		}
		amountEvents++
		seenEvents[ev.EventType]++
		if ev.LedgerAmountMinor == nil || ev.LedgerCurrency != "USD" || (ev.FXRate != "1.10" && ev.FXRate != "1.50") {
			t.Fatalf("V030-P2-03 REGRESSION: amount-bearing event %s (reason=%s, approval=%s) missing structured FX fields: %+v",
				ev.EventType, ev.Reason, ev.ApprovalID, ev)
		}
		// Verify historical ticket kept its creation-time 1.10 / 88 USD snapshot!
		if ev.ApprovalID == oldTicketID && (ev.EventType == "APPROVAL_CREATED" || ev.EventType == "APPROVAL_APPROVED") {
			if *ev.LedgerAmountMinor != 88 || ev.FXRate != "1.10" {
				t.Fatalf("V030-P2-03 REGRESSION: historical ticket event %s drifted from 88@1.10: got %d@%s",
					ev.EventType, *ev.LedgerAmountMinor, ev.FXRate)
			}
		}
		// Verify denied hard-limit & daily-limit events record evaluated exposure!
		if ev.Reason == "HARD_AMOUNT_LIMIT_EXCEEDED" && (*ev.LedgerAmountMinor != 225 || ev.FXRate != "1.50") {
			t.Fatalf("HARD_AMOUNT_LIMIT_EXCEEDED expected 225@1.50, got %d@%s", *ev.LedgerAmountMinor, ev.FXRate)
		}
		if ev.Reason == "DAILY_LIMIT_EXCEEDED" && (*ev.LedgerAmountMinor != 180 || ev.FXRate != "1.50") {
			t.Fatalf("DAILY_LIMIT_EXCEEDED expected 180@1.50, got %d@%s", *ev.LedgerAmountMinor, ev.FXRate)
		}
		if ev.EventType == "APPROVAL_CANCELLED" && (*ev.LedgerAmountMinor != 60 || ev.FXRate != "1.50") {
			t.Fatalf("APPROVAL_CANCELLED expected 60@1.50, got %d@%s", *ev.LedgerAmountMinor, ev.FXRate)
		}
	}
	if amountEvents != 17 ||
		seenEvents["APPROVAL_CREATED"] != 3 ||
		seenEvents["APPROVAL_APPROVED"] != 2 ||
		seenEvents["APPROVAL_CANCELLED"] != 1 ||
		seenEvents["REQUEST_ESCALATED"] != 3 ||
		seenEvents["INTENT_MISMATCH"] != 1 ||
		seenEvents["GRANT_CONSUMED"] != 1 ||
		seenEvents["REQUEST_DISPATCHING"] != 2 ||
		seenEvents["REQUEST_ALLOWED"] != 2 ||
		seenEvents["REQUEST_DENIED"] != 2 {
		t.Fatalf("unexpected audit event distribution (amountEvents=%d): %+v", amountEvents, seenEvents)
	}
}

// TestV030P208RunServeLargeCrossAgentMetricsNoOverflow verifies live /metrics
// never wraps around to a negative wirefuse_daily_spend_minor when multiple
// independent agent buckets each commit valid int64 amounts whose sum exceeds
// math.MaxInt64.
func TestV030P208RunServeLargeCrossAgentMetricsNoOverflow(t *testing.T) {
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "large-policy.yaml")
	statePath := filepath.Join(tmp, "state.json")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	caDir := filepath.Join(tmp, "ca")

	t.Setenv("WF_LARGE_T1", "tok-large-1")
	t.Setenv("WF_LARGE_T2", "tok-large-2")
	t.Setenv("WF_LARGE_T3", "tok-large-3")
	polDoc := `version: 1
secrets:
  T1:
    from_env: WF_LARGE_T1
  T2:
    from_env: WF_LARGE_T2
  T3:
    from_env: WF_LARGE_T3
agents:
  - id: "bot-1"
    token_secret: "T1"
  - id: "bot-2"
    token_secret: "T2"
  - id: "bot-3"
    token_secret: "T3"
services:
  - name: "large"
    host: "api.bank.example.com"
    port: 443
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      daily_limit: 9223372036854775807
`
	if err := os.WriteFile(policyPath, []byte(polDoc), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	cfg, err := policy.LoadFile(policyPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	unit := policy.ServiceAccountingUnit(&cfg.Services[0])

	// Seed three independent agent buckets at 2^62 = 4611686018427387904 each!
	// Sum = 3 * 2^62 = 13835058055282163712 (exceeds math.MaxInt64).
	const twoTo62 int64 = 1 << 62
	st, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	for _, aid := range []string{"bot-1", "bot-2", "bot-3"} {
		k := policy.FormatLedgerKey("large", aid, "")
		rid, _, ok, rerr := st.ReserveDailySpendWithUnit(k, "req-"+aid, unit, twoTo62, 9223372036854775807)
		if rerr != nil || !ok {
			t.Fatalf("seed %s: ok=%v err=%v", aid, ok, rerr)
		}
		if derr := st.MarkDispatched(k, rid); derr != nil {
			t.Fatalf("MarkDispatched %s: %v", aid, derr)
		}
		if cerr := st.MarkCommitted(k, rid); cerr != nil {
			t.Fatalf("MarkCommitted %s: %v", aid, cerr)
		}
	}
	_ = st.Close()

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	adminBase := "http://" + adminAddr
	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", "large-tok",
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
		})
	}()

	httpClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	var metricsBody string
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		resp, err := httpClient.Get(adminBase + "/metrics")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				metricsBody = string(b)
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	serveCancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("runServeContext shutdown: %v", err)
	}

	want := `wirefuse_daily_spend_minor{service="large"} 13835058055282163712`
	if !strings.Contains(metricsBody, want) {
		t.Fatalf("V030-P2-08 REGRESSION: expected exact non-overflowing sum %q in /metrics:\n%s", want, metricsBody)
	}
}

// TestV040R2P204CancelDuringReadyWaitExitsPromptly verifies that cancelling
// runServeContext while a ReadyApprovalChannel (Telegram) has not finished
// startup sync interrupts the 10-second readiness wait immediately, cleanly
// shuts down the bot goroutine, and releases the ledger file lock (closing V040-P2-04).
func TestV040R2P204CancelDuringReadyWaitExitsPromptly(t *testing.T) {
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	statePath := filepath.Join(tmp, "state.json")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	caDir := filepath.Join(tmp, "ca")

	if err := os.WriteFile(policyPath, []byte(`version: 1
services:
  - name: "svc"
    host: "api.bank.example.com"
    port: 443
    methods: ["POST"]
`), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	firstReq := make(chan struct{}, 1)
	mockProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case firstReq <- struct{}{}:
		default:
		}
		http.Error(w, "telegram temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer mockProxy.Close()

	serveCtx, serveCancel := context.WithCancel(context.Background())
	defer serveCancel()

	start := time.Now()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", freeLocalAddr(t),
			"--admin", freeLocalAddr(t),
			"--ca-dir", caDir,
			"--audit", auditPath,
			"--state", statePath,
			"--telegram-token", "123456:TESTTOKEN",
			"--telegram-chat-ids", "11111",
			"--telegram-proxy", mockProxy.URL,
		})
	}()

	select {
	case <-firstReq:
	case err := <-serveDone:
		t.Fatalf("runServeContext exited prematurely before Telegram startup request: %v", err)
	case <-time.After(5 * time.Second):
		serveCancel()
		t.Fatal("timed out waiting for Telegram startup request")
	}

	cancelAt := time.Now()
	serveCancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("runServeContext returned error on cancel during readiness wait: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("V040-P2-04 REGRESSION: runServeContext took >4s to exit after cancellation (total elapsed=%v)", time.Since(start))
	}
	if elapsed := time.Since(cancelAt); elapsed > 2*time.Second {
		t.Fatalf("V040-P2-04 REGRESSION: cancel-to-exit latency=%v exceeds 2s", elapsed)
	}

	// Verify state lock was cleanly released so a new process can open statePath immediately.
	st, err := policy.OpenState(statePath)
	if err != nil {
		t.Fatalf("state lock not released after early cancel: %v", err)
	}
	_ = st.Close()
}

// TestV040R5P201StartupReadinessSequencing verifies R4-P2-01 deterministically
// and under 120 real runServeContext launches:
//  1. While admin is serving before proxy binds, /readyz returns 503 with proxy_ok=false;
//     once both listeners bind, /readyz returns 200 with proxy_ok=true and the
//     very first proxy connection + HTTP request succeed immediately.
//  2. Proxy bind failure or admin bind failure cleans up any already-bound
//     listener and releases the exclusive state file lock cleanly.
//  3. Across 120 real runServeContext launches (matching Codex R4 Appendix A),
//     the first TCP dial to proxy right after /readyz returns 200 succeeds 120/120.
func TestV040R5P201StartupReadinessSequencing(t *testing.T) {
	base := t.TempDir()
	bankSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer bankSrv.Close()
	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	policyPath := filepath.Join(base, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: unit
    host: "%s"
    port: %d
    allow_insecure_http: true
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 1
      currency_default: "USD"
    rules:
      auto_allow_max: 100
      hard_deny_above: 100
      daily_limit: 100
`, bankURL.Hostname(), bankPort)), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	caDir := filepath.Join(base, "ca")

	// 1. Deterministic hook test: 503 before proxy binds -> 200 after proxy binds -> first call succeeds -> shutdown cleans up!
	t.Run("deterministic_not_ready_before_proxy_then_ready", func(t *testing.T) {
		dir := t.TempDir()
		adminLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("bind adminLn: %v", err)
		}

		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		defer client.CloseIdleConnections()

		sawPreReady503 := false
		readyCh := make(chan [2]string, 1)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- runServeWithHooks(ctx, []string{
				"-c", policyPath,
				"--listen", "127.0.0.1:0",
				"--admin", adminLn.Addr().String(),
				"--admin-token", "r5-tok",
				"--ca-dir", caDir,
				"--audit", filepath.Join(dir, "audit.jsonl"),
				"--state", filepath.Join(dir, "state.json"),
				"--allow-private-upstream",
			}, serveHooks{
				adminListener: adminLn,
				beforeProxyReady: func(adminAddr string) {
					for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); {
						resp, gerr := client.Get("http://" + adminAddr + "/readyz")
						if gerr == nil {
							body, _ := io.ReadAll(resp.Body)
							_ = resp.Body.Close()
							if resp.StatusCode != http.StatusServiceUnavailable {
								t.Errorf("R4-P2-01 REGRESSION: expected 503 before proxy ready, got %d body=%s", resp.StatusCode, string(body))
								return
							}
							if !strings.Contains(string(body), `"proxy_ok":false`) || !strings.Contains(string(body), "proxy: listener not ready") {
								t.Errorf("expected proxy_ok=false in pre-ready /readyz body, got %s", string(body))
								return
							}
							sawPreReady503 = true
							return
						}
						time.Sleep(time.Millisecond)
					}
					t.Error("timed out polling /readyz before proxy ready")
				},
				onReady: func(pAddr, aAddr string) {
					readyCh <- [2]string{pAddr, aAddr}
				},
			})
		}()

		var addrs [2]string
		select {
		case addrs = <-readyCh:
		case err := <-done:
			t.Fatalf("runServeWithHooks exited early: %v", err)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("timed out waiting for onReady")
		}
		if !sawPreReady503 {
			cancel()
			t.Fatal("beforeProxyReady did not observe 503")
		}

		// Now /readyz MUST return 200 with proxy_ok=true AND first proxy call MUST succeed!
		resp, err := client.Get("http://" + addrs[1] + "/readyz")
		if err != nil {
			cancel()
			t.Fatalf("GET /readyz after ready: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"proxy_ok":true`) {
			cancel()
			t.Fatalf("expected 200 with proxy_ok=true, got %d body=%s", resp.StatusCode, string(body))
		}

		pURL, _ := url.Parse("http://" + addrs[0])
		agentClient := &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(pURL), DisableKeepAlives: true},
		}
		postResp, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"amount":25}`))
		if err != nil {
			cancel()
			t.Fatalf("first proxy POST failed right after /readyz 200: %v", err)
		}
		_, _ = io.Copy(io.Discard, postResp.Body)
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("expected 200 on first proxy POST, got %d", postResp.StatusCode)
		}

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("shutdown failed: %v", err)
		}
		// State lock released on shutdown.
		st, err := policy.OpenState(filepath.Join(dir, "state.json"))
		if err != nil {
			t.Fatalf("state lock not released: %v", err)
		}
		_ = st.Close()
	})

	// 2. Proxy bind failure cleans up and releases state lock.
	t.Run("proxy_bind_failure_cleans_up", func(t *testing.T) {
		dir := t.TempDir()
		occupied, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("occupy port: %v", err)
		}
		defer func() { _ = occupied.Close() }()

		statePath := filepath.Join(dir, "state.json")
		if err := runServeContext(context.Background(), []string{
			"-c", policyPath,
			"--listen", occupied.Addr().String(),
			"--admin", "127.0.0.1:0",
			"--admin-token", "r5-tok",
			"--ca-dir", caDir,
			"--audit", filepath.Join(dir, "audit.jsonl"),
			"--state", statePath,
		}); err == nil {
			t.Fatal("expected error when proxy listen address is already in use")
		}
		st, err := policy.OpenState(statePath)
		if err != nil {
			t.Fatalf("state lock leaked after proxy bind failure: %v", err)
		}
		_ = st.Close()
	})

	// 3. Admin bind failure closes the already-bound proxy listener and releases state lock.
	t.Run("admin_bind_failure_closes_proxy_listener_and_releases_lock", func(t *testing.T) {
		dir := t.TempDir()
		occupiedAdmin, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("occupy admin port: %v", err)
		}
		defer func() { _ = occupiedAdmin.Close() }()

		proxyAddr := freeLocalAddr(t)
		statePath := filepath.Join(dir, "state.json")
		if err := runServeContext(context.Background(), []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", occupiedAdmin.Addr().String(),
			"--admin-token", "r5-tok",
			"--ca-dir", caDir,
			"--audit", filepath.Join(dir, "audit.jsonl"),
			"--state", statePath,
		}); err == nil {
			t.Fatal("expected error when admin listen address is already in use")
		}
		// Proxy listener MUST have been closed cleanly so proxyAddr is immediately re-bindable!
		rebind, err := net.Listen("tcp", proxyAddr)
		if err != nil {
			t.Fatalf("proxy listener leaked after admin bind failure: %v", err)
		}
		_ = rebind.Close()

		st, err := policy.OpenState(statePath)
		if err != nil {
			t.Fatalf("state lock leaked after admin bind failure: %v", err)
		}
		_ = st.Close()
	})

	// 4. Real 120-launch readiness probe (Codex Round 4 Appendix A): first TCP
	// dial to proxy immediately after /readyz returns 200 MUST succeed 120/120!
	t.Run("ready_probe_120_real_launches_zero_refused", func(t *testing.T) {
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		defer client.CloseIdleConnections()

		const launches = 120
		for i := 0; i < launches; i++ {
			dir := t.TempDir()
			proxyAddr, adminAddr := freeLocalAddr(t), freeLocalAddr(t)
			for proxyAddr == adminAddr {
				adminAddr = freeLocalAddr(t)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- runServeContext(ctx, []string{
					"-c", policyPath,
					"--listen", proxyAddr,
					"--admin", adminAddr,
					"--admin-token", "r5-tok",
					"--ca-dir", caDir,
					"--audit", filepath.Join(dir, "audit.jsonl"),
					"--state", filepath.Join(dir, "state.json"),
					"--allow-private-upstream",
				})
			}()

			ready := false
			for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); {
				res, gerr := client.Get("http://" + adminAddr + "/readyz")
				if gerr == nil {
					_, _ = io.Copy(io.Discard, res.Body)
					_ = res.Body.Close()
					if res.StatusCode == http.StatusOK {
						ready = true
						break
					}
				}
				time.Sleep(250 * time.Microsecond)
			}
			if !ready {
				cancel()
				t.Fatalf("launch %d/%d never became ready: err=%v", i+1, launches, <-done)
			}
			conn, derr := net.DialTimeout("tcp", proxyAddr, 250*time.Millisecond)
			if derr != nil {
				cancel()
				<-done
				t.Fatalf("R4-P2-01 REGRESSION launch %d/%d: /readyz returned 200 but immediate proxy dial failed: %v", i+1, launches, derr)
			}
			_ = conn.Close()
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("launch %d/%d shutdown error: %v", i+1, launches, err)
			}
		}
	})
}
