package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const defaultDialBudget = 15 * time.Second

var (
	// ErrPrivateIPBlocked is returned when SSRF netguard blocks a private,
	// loopback, link-local, reserved, NAT64, or cloud metadata address.
	ErrPrivateIPBlocked = errors.New("proxy: blocked private, reserved, or metadata upstream IP")

	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "This network"
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved + Limited Broadcast (255.255.255.255)
		netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 IPv4/IPv6 NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 Local-Use NAT64
		netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
		netip.MustParsePrefix("2001::/32"),       // Teredo tunneling
		netip.MustParsePrefix("2001:db8::/32"),   // Documentation
		netip.MustParsePrefix("2002::/16"),       // 6to4 tunneling
	}
)

// SafeDialContext returns a DialContext function that resolves DNS within a
// bounded budget and blocks private/loopback/link-local/reserved/NAT64/metadata
// IPs unless allowPrivate is explicitly enabled (e.g. for local demo/tests).
// Dialing the validated IP directly also defeats DNS-rebinding TOCTOU attacks.
func SafeDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   defaultDialBudget,
		KeepAlive: 30 * time.Second,
	}
	if allowPrivate {
		return dialer.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCtx, cancel := withMaxTimeout(ctx, defaultDialBudget)
		defer cancel()

		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid dial addr %q: %w", addr, err)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if isBlockedAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrPrivateIPBlocked, ip)
			}
			return dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		ips, err := net.DefaultResolver.LookupIPAddr(dialCtx, host)
		if err != nil {
			return nil, fmt.Errorf("proxy: resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("proxy: no IPs resolved for %q", host)
		}

		var allowed []netip.Addr
		for _, ipAddr := range ips {
			if ipAddr.Zone != "" {
				return nil, fmt.Errorf("%w: %s resolved with IPv6 zone %q", ErrPrivateIPBlocked, host, ipAddr.Zone)
			}
			parsed, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			parsed = parsed.Unmap()
			if isBlockedAddr(parsed) {
				return nil, fmt.Errorf("%w: %s resolved to %s", ErrPrivateIPBlocked, host, parsed)
			}
			allowed = append(allowed, parsed)
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf("proxy: no valid IPs for %q", host)
		}

		var lastErr error
		for _, ip := range allowed {
			if dialCtx.Err() != nil {
				return nil, dialCtx.Err()
			}
			conn, err := dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func withMaxTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func isBlockedAddr(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
