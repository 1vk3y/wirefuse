package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

var (
	// ErrPrivateIPBlocked is returned when SSRF netguard blocks a private,
	// loopback, link-local, or cloud metadata address.
	ErrPrivateIPBlocked = errors.New("proxy: blocked private or metadata upstream IP")

	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

// SafeDialContext returns a DialContext function that resolves DNS and blocks
// private/loopback/link-local/metadata IPs unless allowPrivate is explicitly
// enabled (e.g. for local demo/tests). Dialing the validated IP directly also
// defeats DNS-rebinding TOCTOU attacks.
func SafeDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if allowPrivate {
		return dialer.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid dial addr %q: %w", addr, err)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if isBlockedAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrPrivateIPBlocked, ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("proxy: resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("proxy: no IPs resolved for %q", host)
		}

		var allowed []netip.Addr
		for _, ipAddr := range ips {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if isBlockedAddr(addr) {
				return nil, fmt.Errorf("%w: %s resolved to %s", ErrPrivateIPBlocked, host, addr)
			}
			allowed = append(allowed, addr)
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("proxy: no valid IPs for %q", host)
		}

		var lastErr error
		for _, ip := range allowed {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func isBlockedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr)
}
