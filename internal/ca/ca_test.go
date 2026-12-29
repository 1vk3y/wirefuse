package ca

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestMintLeafDNSAndIPVerification(t *testing.T) {
	root, err := NewEphemeral()
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	pool := root.CertPool()

	cases := []struct {
		input      string
		verifyName string
	}{
		{"api.bank.example.com", "api.bank.example.com"},
		{"API.STRIPE.COM:443", "api.stripe.com"},
		{"127.0.0.1:8443", "127.0.0.1"},
		{"[::1]:443", "::1"},
	}

	for _, tc := range cases {
		leaf, err := root.MintLeaf(tc.input)
		if err != nil {
			t.Fatalf("MintLeaf(%q): %v", tc.input, err)
		}
		if leaf.Leaf == nil {
			t.Fatalf("MintLeaf(%q): nil parsed Leaf", tc.input)
		}
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
			DNSName: tc.verifyName,
			Roots:   pool,
		}); err != nil {
			t.Fatalf("Verify(%q -> %q) failed: %v", tc.input, tc.verifyName, err)
		}
	}

	if _, err := root.MintLeaf("   "); err == nil {
		t.Fatal("expected error for empty host")
	}
}

func TestLoadOrCreatePersistenceAndFailClosedPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")

	ca1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreate: %v", err)
	}
	keyPath := filepath.Join(dir, "ca.key")
	certPath := filepath.Join(dir, "ca.crt")

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat ca.key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected ca.key mode 0600, got %#o", perm)
		}
	}

	// Second LoadOrCreate must reload the exact same Root CA.
	ca2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreate: %v", err)
	}
	if !bytes.Equal(ca1.RootPEM(), ca2.RootPEM()) {
		t.Fatal("expected reloaded Root CA PEM to match original")
	}

	// Open permissions on ca.key must fail closed on Unix.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if _, err := LoadOrCreate(dir); err == nil {
			t.Fatal("expected LoadOrCreate to reject world-readable ca.key")
		}
		_ = os.Chmod(keyPath, 0o600)
	}

	// Partial CA directory (missing ca.crt) must fail closed.
	if err := os.Remove(certPath); err != nil {
		t.Fatalf("remove ca.crt: %v", err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected LoadOrCreate to reject partial CA directory")
	}

	// Corrupt PEM must fail closed.
	if err := os.WriteFile(certPath, []byte("not-a-pem"), 0o644); err != nil {
		t.Fatalf("write corrupt cert: %v", err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected LoadOrCreate to reject corrupt ca.crt")
	}
}

func TestLeafCacheHitRenewalEvictionAndConcurrency(t *testing.T) {
	root, err := NewEphemeral()
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}
	root.maxLeaves = 3

	// Cache hit returns identical pointer.
	c1, err := root.MintLeaf("a.example.com")
	if err != nil {
		t.Fatalf("mint a: %v", err)
	}
	c1Again, err := root.MintLeaf("A.EXAMPLE.COM:443")
	if err != nil {
		t.Fatalf("mint a again: %v", err)
	}
	if c1 != c1Again {
		t.Fatal("expected cache hit to return identical leaf certificate")
	}

	// Force near-expiry -> must renew with a fresh certificate.
	root.mu.Lock()
	root.byHost["a.example.com"].Value.(*cachedLeaf).expiresAt = time.Now().UTC().Add(10 * time.Minute)
	root.mu.Unlock()
	c1Renewed, err := root.MintLeaf("a.example.com")
	if err != nil {
		t.Fatalf("mint a renewed: %v", err)
	}
	if c1Renewed == c1 {
		t.Fatal("expected near-expiry leaf certificate to be renewed")
	}

	// LRU eviction respects maxLeaves=3.
	for _, h := range []string{"b.example.com", "c.example.com", "d.example.com"} {
		if _, err := root.MintLeaf(h); err != nil {
			t.Fatalf("mint %s: %v", h, err)
		}
	}
	root.mu.Lock()
	cacheLen := root.lru.Len()
	_, hasA := root.byHost["a.example.com"]
	root.mu.Unlock()
	if cacheLen != 3 {
		t.Fatalf("expected LRU len 3, got %d", cacheLen)
	}
	if hasA {
		t.Fatal("expected oldest host a.example.com to be evicted")
	}

	// Concurrent MintLeaf stress test under -race.
	root.maxLeaves = 16
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			host := fmt.Sprintf("svc-%d.example.com", idx%10)
			if _, err := root.MintLeaf(host); err != nil {
				t.Errorf("concurrent MintLeaf(%s): %v", host, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestConcurrentColdStartSingleflightMinting(t *testing.T) {
	root, err := NewEphemeral()
	if err != nil {
		t.Fatalf("NewEphemeral: %v", err)
	}

	const workers = 24
	certs := make([]*tls.Certificate, workers)
	var start sync.WaitGroup
	start.Add(1)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start.Wait()
			c, err := root.MintLeaf("cold-start.bank.example.com")
			if err != nil {
				t.Errorf("MintLeaf: %v", err)
				return
			}
			certs[idx] = c
		}(i)
	}
	start.Done()
	wg.Wait()

	for i := 1; i < workers; i++ {
		if certs[i] != certs[0] {
			t.Fatalf("expected all %d cold-start callers to share 1 minted certificate via singleflight", workers)
		}
	}
}

func TestLoadOrCreateRejectsMismatchedKeyPair(t *testing.T) {
	dirA := filepath.Join(t.TempDir(), "a")
	dirB := filepath.Join(t.TempDir(), "b")
	if _, err := LoadOrCreate(dirA); err != nil {
		t.Fatalf("init A: %v", err)
	}
	if _, err := LoadOrCreate(dirB); err != nil {
		t.Fatalf("init B: %v", err)
	}

	// Copy dirB's cert onto dirA's key -> must fail closed on mismatch!
	certB, err := os.ReadFile(filepath.Join(dirB, "ca.crt"))
	if err != nil {
		t.Fatalf("read certB: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "ca.crt"), certB, 0o644); err != nil {
		t.Fatalf("write mismatched cert: %v", err)
	}
	if _, err := LoadOrCreate(dirA); err == nil {
		t.Fatal("expected LoadOrCreate to reject mismatched ca.crt and ca.key")
	}
}

func TestConcurrentLoadOrCreateConvergesOnSingleRootCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "concurrent-ca")
	const workers = 6
	pems := make([][]byte, workers)
	var start sync.WaitGroup
	start.Add(1)
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			start.Wait()
			c, err := LoadOrCreate(dir)
			if err != nil {
				t.Errorf("worker %d LoadOrCreate: %v", idx, err)
				return
			}
			pems[idx] = c.RootPEM()
		}(i)
	}
	start.Done()
	wg.Wait()

	for i := 1; i < workers; i++ {
		if !bytes.Equal(pems[0], pems[i]) {
			t.Fatalf("R-P2-05 REGRESSION: concurrent LoadOrCreate produced divergent Root CAs (worker 0 != worker %d)", i)
		}
	}
}

func TestLoadOrCreateReadOnlyPreProvisionedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX read-only directory mode semantics do not apply on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses POSIX read-only directory permissions")
	}

	dir := filepath.Join(t.TempDir(), "ro-ca")
	orig, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("initial LoadOrCreate: %v", err)
	}
	// Remove lock file and lock down key to 0400 + dir to 0500 (mirrors K8s Secret mount).
	_ = os.Remove(filepath.Join(dir, ".ca.lock"))
	if err := os.Chmod(filepath.Join(dir, "ca.key"), 0o400); err != nil {
		t.Fatalf("chmod ca.key: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	defer func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.Chmod(filepath.Join(dir, "ca.key"), 0o600)
	}()

	reloaded, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("LoadOrCreate on read-only pre-provisioned dir failed: %v", err)
	}
	if !bytes.Equal(orig.RootPEM(), reloaded.RootPEM()) {
		t.Fatal("reloaded CA PEM mismatch")
	}

	// Empty read-only dir must still fail closed.
	emptyRO := filepath.Join(t.TempDir(), "empty-ro")
	if err := os.MkdirAll(emptyRO, 0o500); err != nil {
		t.Fatalf("mkdir emptyRO: %v", err)
	}
	defer func() { _ = os.Chmod(emptyRO, 0o700) }()
	if _, err := LoadOrCreate(emptyRO); err == nil {
		t.Fatal("expected empty read-only CA dir to fail closed")
	}
}
