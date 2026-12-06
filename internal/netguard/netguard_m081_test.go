package netguard_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/aaryx/kernveil/internal/netguard"
)

type fakeResolver struct {
	addrs []net.IPAddr
	calls int
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	f.calls++
	return f.addrs, nil
}

type errResolver struct{ err error }

func (e errResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	return nil, e.err
}

func TestSafeDialContext_M081_ErrorPaths(t *testing.T) {
	dial := netguard.SafeDialContextWithResolver(false, nil, nil)
	if _, err := dial(context.Background(), "tcp", "no-port"); !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress on missing port, got %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "127.0.0.1:80"); !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress on blocked loopback literal, got %v", err)
	}
	dialZone := netguard.SafeDialContextWithResolver(false, nil, &fakeResolver{
		addrs: []net.IPAddr{{IP: net.ParseIP("93.184.216.34"), Zone: "eth0"}},
	})
	if _, err := dialZone(context.Background(), "tcp", "zone.example:443"); !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress on resolved zone IP, got %v", err)
	}
	dialErr := netguard.SafeDialContextWithResolver(false, nil, errResolver{err: errors.New("dns down")})
	if _, err := dialErr(context.Background(), "tcp", "err.example:443"); err == nil {
		t.Fatal("expected DNS resolver error")
	}
}

func TestValidateIP_IANA2024IPv6ZoneAndDNSRebinding(t *testing.T) {
	mustBlock := []string{
		"2001:10::1",       // Deprecated ORCHID (RFC 4843)
		"2001:20::1",       // ORCHIDv2 (RFC 7343)
		"2001:3::1",        // IETF Protocol Assignments (2001::/23)
		"3fff::1",          // IPv6 Documentation Prefix (RFC 9637)
		"3fff:fff:ffff::1", // IPv6 Documentation Prefix upper bound
		"5f00::1",          // Segment Routing SRv6 SIDs (RFC 9602)
	}
	for _, s := range mustBlock {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", s)
		}
		if err := netguard.ValidateIP(ip, false); !errors.Is(err, netguard.ErrBlockedAddress) {
			t.Fatalf("expected IANA special-purpose IP %s to be blocked, got %v", s, err)
		}
	}

	// Zone-qualified IPv6 literal in SafeDialContextWithResolver must fail closed BEFORE DNS lookup.
	res := &fakeResolver{addrs: []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}}
	dial := netguard.SafeDialContextWithResolver(false, &net.Dialer{}, res)
	if _, err := dial(context.Background(), "tcp", "[fe80::1%eth0]:443"); !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected zone-qualified IPv6 literal to fail closed with ErrBlockedAddress, got %v", err)
	}
	if res.calls != 0 {
		t.Fatalf("zone-qualified literal triggered %d DNS lookups instead of failing closed locally", res.calls)
	}

	// Mixed public + metadata DNS response (rebinding vector) must fail closed without dialing.
	rebindingRes := &fakeResolver{
		addrs: []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("169.254.169.254")},
		},
	}
	dialRebind := netguard.SafeDialContextWithResolver(false, &net.Dialer{}, rebindingRes)
	if _, err := dialRebind(context.Background(), "tcp", "evil.example:443"); !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected mixed public+metadata DNS resolution to fail closed, got %v", err)
	}

	// Synthetic resolver returning RFC 9637 / empty / DNS error fails closed, and AllowPrivate dials localhost.
	rfc9637Res := &fakeResolver{addrs: []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("3fff::1")}}}
	if _, err := netguard.SafeDialContextWithResolver(false, &net.Dialer{}, rfc9637Res)(context.Background(), "tcp", "doc.example:443"); !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected RFC 9637 resolved IP to fail closed, got %v", err)
	}
	if _, err := netguard.SafeDialContextWithResolver(false, &net.Dialer{}, &fakeResolver{})(context.Background(), "tcp", "empty.example:443"); err == nil {
		t.Fatal("expected empty resolver response to fail")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for i := 0; i < 2; i++ {
			if c, aerr := ln.Accept(); aerr == nil {
				_ = c.Close()
			}
		}
	}()
	privRes := &fakeResolver{addrs: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}}
	conn, err := netguard.SafeDialContextWithResolver(true, &net.Dialer{}, privRes)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("expected AllowPrivate local dial to succeed: %v", err)
	}
	_ = conn.Close()

	// Zone-qualified IPv4-mapped IPv6 loopback must STILL fail closed via parsedAddr.Zone() != ""
	// even when allowLoopback=true would otherwise allow 127.0.0.1!
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if c, zerr := netguard.SafeDialContextWithResolver(true, &net.Dialer{}, res)(context.Background(), "tcp", "[::ffff:127.0.0.1%lo0]:"+port); !errors.Is(zerr, netguard.ErrBlockedAddress) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("SECURITY BUG (D-081-09): zone-qualified IPv6 literal bypassed Zone check when allowLoopback=true: err=%v", zerr)
	}
}
