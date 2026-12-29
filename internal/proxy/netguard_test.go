package proxy

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSafeDialContextBlocksPrivateAndReservedAddresses(t *testing.T) {
	dial := SafeDialContext(false)

	blockedTargets := []string{
		"127.0.0.1:443",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"169.254.169.254:80",
		"100.64.0.1:443",
		"0.0.0.0:80",
		"[::1]:443",
		"[fe80::1]:443",
		"[fe80::1%eth0]:443",
		"[64:ff9b::192.0.2.1]:443",
		"[2001::1]:443",
		"[2002:c000:0201::1]:443",
		"[::ffff:127.0.0.1]:443",
		"localhost:443",
	}

	for _, target := range blockedTargets {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := dial(ctx, "tcp", target)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrPrivateIPBlocked) {
			t.Errorf("SafeDialContext(false) target %q: got err=%v, want ErrPrivateIPBlocked", target, err)
		}
	}

	// Malformed address fails cleanly.
	if _, err := dial(context.Background(), "tcp", "missing-port"); err == nil {
		t.Fatal("expected error for malformed host:port")
	}

	// Shorter caller deadline is preserved by withMaxTimeout.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer shortCancel()
	gotCtx, gotCancel := withMaxTimeout(shortCtx, 15*time.Second)
	defer gotCancel()
	if gotCtx != shortCtx {
		t.Fatal("expected withMaxTimeout to keep caller's shorter deadline")
	}
}

func TestSafeDialContextAllowPrivateAndServerAddr(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()

	dial := SafeDialContext(true)
	conn, err := dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("SafeDialContext(true) loopback dial failed: %v", err)
	}
	osl := newOneShotListener(conn)
	if osl.Addr() == nil {
		t.Fatal("expected non-nil oneShotListener.Addr()")
	}
	_ = osl.Close()
	_ = conn.Close()
	<-done
}
