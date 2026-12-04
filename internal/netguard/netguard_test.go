package netguard

import (
	"context"
	"errors"
	"net"
	"net/url"
	"testing"
)

func TestValidateIP_SSRFMatrix(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.1.2.3", // RFC 1122 "this network"
		"10.0.0.1",
		"172.16.5.4",
		"192.0.0.1", // RFC 6890 IETF protocol assignment
		"192.0.2.1", // TEST-NET-1
		"192.88.99.1",
		"192.168.1.10",
		"198.18.0.1",      // RFC 2544 benchmarking
		"198.51.100.1",    // TEST-NET-2
		"203.0.113.1",     // TEST-NET-3
		"169.254.169.254", // Cloud instance metadata
		"100.64.0.1",      // CGNAT RFC 6598
		"224.0.0.1",       // Multicast
		"240.0.0.1",       // Reserved RFC 1112
		"255.255.255.255", // Limited broadcast
		"::",
		"::127.0.0.1",       // Deprecated IPv4-compatible IPv6 loopback
		"::169.254.169.254", // Deprecated IPv4-compatible IPv6 metadata
		"::ffff:169.254.169.254",
		"::ffff:0.0.0.0",
		"64:ff9b::169.254.169.254", // NAT64 well-known prefix
		"64:ff9b:1::10.0.0.1",      // NAT64 local prefix
		"100::1",                   // Discard-only
		"2001::1",                  // Teredo
		"2001:db8::1",              // Documentation
		"2002:7f00:0001::",         // 6to4 encoding 127.0.0.1
		"fe80::1",
		"fc00::1",
		"fec0::1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if err := ValidateIP(ip, false); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress for %s (allowLoopback=false), got %v", s, err)
		}
		if err := ValidateIP(ip, true); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress for %s (allowLoopback=true), got %v", s, err)
		}
	}

	if err := ValidateIP(net.ParseIP("127.0.0.1"), false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected loopback blocked when allowLoopback=false, got %v", err)
	}
	if err := ValidateIP(net.ParseIP("::1"), false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected IPv6 loopback blocked when allowLoopback=false, got %v", err)
	}
	if err := ValidateIP(net.ParseIP("127.0.0.1"), true); err != nil {
		t.Fatalf("expected loopback allowed when allowLoopback=true: %v", err)
	}
	if err := ValidateIP(net.ParseIP("::1"), true); err != nil {
		t.Fatalf("expected IPv6 loopback allowed when allowLoopback=true: %v", err)
	}
	if err := ValidateIP(net.ParseIP("::ffff:127.0.0.1"), false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected mapped loopback blocked when allowLoopback=false: %v", err)
	}
	if err := ValidateIP(net.ParseIP("::ffff:127.0.0.1"), true); err != nil {
		t.Fatalf("expected mapped loopback allowed when allowLoopback=true: %v", err)
	}
	if err := ValidateIP(net.ParseIP("151.101.0.223"), false); err != nil {
		t.Fatalf("expected public IPv4 allowed: %v", err)
	}
	if err := ValidateIP(net.ParseIP("2606:4700:4700::1111"), false); err != nil {
		t.Fatalf("expected public IPv6 allowed: %v", err)
	}
	if err := ValidateIP(nil, false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected nil IP rejected: %v", err)
	}
}

func TestNewHTTPTransport_IgnoresEnvProxyAndFuzzValidateIP(t *testing.T) {
	tr := NewHTTPTransport(false, 0)
	if tr.Proxy != nil {
		t.Fatal("expected Proxy=nil to prevent HTTP_PROXY SSRF bypass")
	}
}

func FuzzValidateIP(f *testing.F) {
	seeds := [][]byte{
		{127, 0, 0, 1},
		{169, 254, 169, 254},
		{0, 1, 2, 3},
		{151, 101, 0, 223},
		net.ParseIP("::169.254.169.254"),
		net.ParseIP("64:ff9b::10.0.0.1"),
		net.ParseIP("2002:a00:1::"),
		net.ParseIP("2606:4700:4700::1111"),
	}
	for _, s := range seeds {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, raw []byte, allowLoopback bool) {
		ip := net.IP(raw)
		err := ValidateIP(ip, allowLoopback)
		if len(raw) != 4 && len(raw) != 16 {
			if !errors.Is(err, ErrBlockedAddress) {
				t.Fatalf("invalid-length IP %d bytes was not blocked: %v", len(raw), err)
			}
			return
		}
		if err == nil && !allowLoopback && ip.IsLoopback() {
			t.Fatalf("loopback IP %s leaked when allowLoopback=false", ip)
		}
		if err == nil && (ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast()) {
			t.Fatalf("non-global IP %s bypassed ValidateIP", ip)
		}
	})
}

func TestSafeDialContext_BlocksPrivateLiterals(t *testing.T) {
	dial := SafeDialContext(false, nil)
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:80", "10.0.0.1:443"} {
		_, err := dial(context.Background(), "tcp", addr)
		if !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("expected ErrBlockedAddress dialing %s, got %v", addr, err)
		}
	}
	u, _ := url.Parse("http://127.0.0.1:8080")
	if !AllowLoopbackForURL(u, true) {
		t.Fatal("expected AllowLoopbackForURL true for local fixture")
	}
	uPub, _ := url.Parse("https://pypi.org")
	if AllowLoopbackForURL(uPub, true) {
		t.Fatal("expected AllowLoopbackForURL false for non-loopback host")
	}
}
