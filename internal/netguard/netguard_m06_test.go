package netguard

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewHTTPTransport_EndToEndLoopbackAndSSRFBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// 1. Transport permitting loopback succeeds against httptest loopback server.
	cAllow := &http.Client{Transport: NewHTTPTransport(true, 5*time.Second)}
	resp, err := cAllow.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected loopback GET with allowLoopback=true to succeed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("unexpected body %q", string(body))
	}

	// 2. Transport forbidding loopback blocks httptest loopback server cleanly!
	cBlock := &http.Client{Transport: NewHTTPTransport(false, 5*time.Second)}
	if _, err := cBlock.Get(srv.URL); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress when allowLoopback=false hits loopback, got %v", err)
	}

	// 3. SafeDialContext edge cases: missing port and localhost name blocking.
	dial := SafeDialContext(false, nil)
	if _, err := dial(context.Background(), "tcp", "not-host-port"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected invalid host:port blocked, got %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "localhost:443"); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected localhost:443 blocked when allowLoopback=false, got %v", err)
	}
	if !IsExplicitLoopbackHost("LOCALHOST") || !IsExplicitLoopbackHost("::1") || IsExplicitLoopbackHost("10.0.0.1") {
		t.Fatal("unexpected IsExplicitLoopbackHost classification")
	}
	if AllowLoopbackForURL(nil, true) {
		t.Fatal("nil URL must return false")
	}
	_ = strings.TrimSpace
}
