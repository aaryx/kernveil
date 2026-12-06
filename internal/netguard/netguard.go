// Package netguard implements SSRF and DNS-rebinding defenses for KERNVEIL's
// bounded outbound HTTPS clients (package registries, verified artifact
// downloaders, and vulnerability intelligence providers).
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrBlockedAddress indicates an outbound dial or DNS resolution target
// resolved to a prohibited private, loopback, link-local, transition, or special-purpose address.
var ErrBlockedAddress = errors.New("outbound network address blocked by SSRF policy")

var blockedSpecialPrefixes = []netip.Prefix{
	// IPv4 special-purpose / non-global ranges (IANA IPv4 Special-Purpose Registry).
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network" (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),      // Private (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared Address Space / CGNAT (RFC 6598)
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-Local & Cloud Metadata (RFC 3927)
	netip.MustParsePrefix("172.16.0.0/12"),   // Private (RFC 1918)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // Deprecated 6to4 Relay Anycast (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),  // Private (RFC 1918)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast (RFC 5771)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved & Limited Broadcast 255.255.255.255 (RFC 1112)

	// IPv6 transition, tunneling, special-purpose & non-global ranges (anti-SSRF defense-in-depth).
	netip.MustParsePrefix("::/96"),          // Deprecated IPv4-compatible IPv6 (::127.0.0.1, ::169.254.169.254) & ::/128
	netip.MustParsePrefix("::ffff:0:0/96"),  // IPv4-mapped IPv6 fallback guard
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 Well-Known Prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 Local-Use Prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),       // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001::/23"),      // IETF Protocol Assignments incl. Teredo & Benchmarking (RFC 2928 / IANA)
	netip.MustParsePrefix("2001::/32"),      // Teredo Tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),    // Benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),   // Deprecated ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),   // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:db8::/32"),  // Documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),      // 6to4 Tunneling (RFC 3056)
	netip.MustParsePrefix("3fff::/20"),      // IPv6 Documentation Prefix (RFC 9637)
	netip.MustParsePrefix("5f00::/16"),      // Segment Routing SRv6 SIDs (RFC 9602)
	netip.MustParsePrefix("fc00::/7"),       // Unique Local Addresses (RFC 4193)
	netip.MustParsePrefix("fe80::/10"),      // Link-Local Unicast (RFC 4291)
	netip.MustParsePrefix("fec0::/10"),      // Deprecated Site-Local (RFC 3879)
	netip.MustParsePrefix("ff00::/8"),       // Multicast (RFC 4291)
}

// ValidateIP checks whether ip is safe for outbound public registry / artifact fetches.
// It rejects empty, zone-qualified, unspecified, multicast, private, link-local,
// CGNAT, IPv4-compatible/transition-tunnel, and non-global special-purpose addresses
// (and loopback unless allowLoopback is true).
func ValidateIP(ip net.IP, allowLoopback bool) error {
	if ip == nil {
		return fmt.Errorf("%w: empty IP", ErrBlockedAddress)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("%w: invalid IP %q", ErrBlockedAddress, ip.String())
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("%w: loopback IP %s", ErrBlockedAddress, addr)
	}
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: restricted IP %s", ErrBlockedAddress, addr)
	}
	for _, p := range blockedSpecialPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: special-purpose IP %s (%s)", ErrBlockedAddress, addr, p)
		}
	}
	return nil
}

// IsExplicitLoopbackHost reports whether host explicitly names loopback.
func IsExplicitLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// AllowLoopbackForURL reports whether a caller's configured URL explicitly opts into loopback.
func AllowLoopbackForURL(u *url.URL, allowInsecureHTTP bool) bool {
	if u == nil {
		return false
	}
	return allowInsecureHTTP && IsExplicitLoopbackHost(u.Hostname())
}

// Resolver abstracts hostname IP resolution for deterministic SSRF/rebinding testing.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// SafeDialContext returns a DialContext function that resolves the target hostname,
// validates every returned IP against ValidateIP, and connects strictly to a validated
// IP literal to prevent DNS-rebinding TOCTOU SSRF.
func SafeDialContext(allowLoopback bool, base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SafeDialContextWithResolver(allowLoopback, base, net.DefaultResolver)
}

// SafeDialContextWithResolver behaves identically to SafeDialContext with an explicit DNS resolver.
func SafeDialContextWithResolver(allowLoopback bool, base *net.Dialer, resolver Resolver) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q: %v", ErrBlockedAddress, addr, err)
		}
		// Reject zone-qualified literals (e.g. fe80::1%eth0) immediately before touching DNS.
		if parsedAddr, perr := netip.ParseAddr(host); perr == nil {
			if parsedAddr.Zone() != "" {
				return nil, fmt.Errorf("%w: zone-qualified IP %q rejected", ErrBlockedAddress, host)
			}
			ip := net.IP(parsedAddr.AsSlice())
			if err := ValidateIP(ip, allowLoopback); err != nil {
				return nil, err
			}
			return base.DialContext(ctx, network, net.JoinHostPort(parsedAddr.Unmap().String(), port))
		}
		if ip := net.ParseIP(host); ip != nil {
			if err := ValidateIP(ip, allowLoopback); err != nil {
				return nil, err
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		addrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%w: no addresses for %q", ErrBlockedAddress, host)
		}
		for _, a := range addrs {
			if a.Zone != "" {
				return nil, fmt.Errorf("%w: zone-qualified resolved IP %s%%%s", ErrBlockedAddress, a.IP, a.Zone)
			}
			if verr := ValidateIP(a.IP, allowLoopback); verr != nil {
				return nil, verr
			}
		}
		var lastErr error
		for _, a := range addrs {
			conn, derr := base.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

// NewHTTPTransport returns a hardened http.Transport with TLS >= 1.2 and SafeDialContext.
func NewHTTPTransport(allowLoopback bool, responseHeaderTimeout time.Duration) *http.Transport {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 10 * time.Second
	}
	return &http.Transport{
		Proxy: nil, // Fail closed against HTTP_PROXY / HTTPS_PROXY env SSRF bypasses.
		DialContext: SafeDialContext(allowLoopback, &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}),
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    4,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  responseHeaderTimeout,
	}
}
