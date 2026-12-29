//go:build !windows

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunServeSIGHUPHotReload(t *testing.T) {
	bankSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"status":"OK"}`)
	}))
	defer bankSrv.Close()

	bankURL, _ := url.Parse(bankSrv.URL)
	bankPort, _ := strconv.Atoi(bankURL.Port())

	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	writePolicy := func(enforcement string) {
		doc := fmt.Sprintf(`version: 1
defaults:
  unmatched_host: deny
services:
  - name: sighup-bank
    host: "%s"
    port: %d
    allow_insecure_http: true
    enforcement: %s
    path_prefix: "/v1/transfer"
    methods: ["POST"]
    extract:
      format: json
      amount: "amount"
      amount_scale: 100
      payee: "to"
    rules:
      payee_denylist: ["attacker_*"]
      auto_allow_max: 10000
      hard_deny_above: 100000
`, bankURL.Hostname(), bankPort, enforcement)
		if err := os.WriteFile(policyPath, []byte(doc), 0o600); err != nil {
			t.Fatalf("write policy: %v", err)
		}
	}
	writePolicy("shadow")

	proxyAddr := freeLocalAddr(t)
	adminAddr := freeLocalAddr(t)
	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- runServeContext(serveCtx, []string{
			"-c", policyPath,
			"--listen", proxyAddr,
			"--admin", adminAddr,
			"--admin-token", "sighup-token",
			"--ca-dir", filepath.Join(tmp, "ca"),
			"--audit", filepath.Join(tmp, "audit.jsonl"),
			"--state", filepath.Join(tmp, "state.json"),
			"--allow-private-upstream",
		})
	}()

	httpClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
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

	// Switch policy to enforce and send SIGHUP to self.
	writePolicy("enforce")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		serveCancel()
		t.Fatalf("kill SIGHUP: %v", err)
	}

	// Poll /metrics until wirefuse_policy_reloads_total{result="success"} reaches 1.
	reloaded := false
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		resp, err := httpClient.Get("http://" + adminAddr + "/metrics")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(b), `wirefuse_policy_reloads_total{result="success"} 1`) {
				reloaded = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !reloaded {
		serveCancel()
		t.Fatal("timed out waiting for SIGHUP policy reload to reflect in /metrics")
	}

	// Verify enforce mode is now active!
	pURL, _ := url.Parse("http://" + proxyAddr)
	agentClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			DisableKeepAlives: true,
		},
	}
	resp, err := agentClient.Post(bankSrv.URL+"/v1/transfer", "application/json", strings.NewReader(`{"to":"attacker_1","amount":50}`))
	if err != nil {
		serveCancel()
		t.Fatalf("post after SIGHUP: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		serveCancel()
		t.Fatalf("expected 403 after SIGHUP enforce reload, got %d", resp.StatusCode)
	}

	serveCancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("shutdown failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for shutdown after SIGHUP")
	}
}
