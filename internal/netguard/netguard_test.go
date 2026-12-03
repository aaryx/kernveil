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
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"169.254.169.254", // Cloud instance metadata
		"100.64.0.1",      // CGNAT RFC 6598
		"224.0.0.1",       // Multicast
		"::",
		"fe80::1",
		"fc00::1",
		"::ffff:169.254.169.254",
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
	if err := ValidateIP(net.ParseIP("151.101.0.223"), false); err != nil {
		t.Fatalf("expected public IP allowed: %v", err)
	}
	if err := ValidateIP(nil, false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected nil IP rejected: %v", err)
	}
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
