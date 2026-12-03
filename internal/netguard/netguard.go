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
	"net/url"
	"strings"
	"time"
)

// ErrBlockedAddress indicates an outbound dial or DNS resolution target
// resolved to a prohibited private, loopback, link-local, or CGNAT address.
var ErrBlockedAddress = errors.New("outbound network address blocked by SSRF policy")

var cgnatNet = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// ValidateIP checks whether ip is safe for outbound public registry / artifact fetches.
// When allowLoopback is true (explicit local test fixtures or loopback URLs with opt-in),
// loopback addresses are permitted while private, link-local, CGNAT, multicast, and
// unspecified addresses remain blocked.
func ValidateIP(ip net.IP, allowLoopback bool) error {
	if ip == nil {
		return fmt.Errorf("%w: empty IP", ErrBlockedAddress)
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("%w: unspecified IP %s", ErrBlockedAddress, ip)
	}
	if ip.IsMulticast() {
		return fmt.Errorf("%w: multicast IP %s", ErrBlockedAddress, ip)
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return nil
		}
		return fmt.Errorf("%w: loopback IP %s", ErrBlockedAddress, ip)
	}
	if ip.IsPrivate() {
		return fmt.Errorf("%w: private IP %s", ErrBlockedAddress, ip)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: link-local IP %s", ErrBlockedAddress, ip)
	}
	if cgnatNet != nil && cgnatNet.Contains(ip) {
		return fmt.Errorf("%w: CGNAT IP %s", ErrBlockedAddress, ip)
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

// SafeDialContext returns a DialContext function that resolves the target hostname,
// validates every returned IP against ValidateIP, and connects strictly to a validated
// IP literal to prevent DNS-rebinding TOCTOU SSRF.
func SafeDialContext(allowLoopback bool, base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q: %v", ErrBlockedAddress, addr, err)
		}
		if ip := net.ParseIP(host); ip != nil {
			if err := ValidateIP(ip, allowLoopback); err != nil {
				return nil, err
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%w: no addresses for %q", ErrBlockedAddress, host)
		}
		for _, a := range addrs {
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
		DialContext: SafeDialContext(allowLoopback, &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}),
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
}
