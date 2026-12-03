package identity_test

import (
	"errors"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestSessionStore_LifecycleDomainsClockAndRevocation(t *testing.T) {
	krDir := t.TempDir()
	stDir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	kr, err := keyring.Open(krDir)
	if err != nil {
		t.Fatal(err)
	}
	keyRec, err := kr.Init("local-supervisor", now)
	if err != nil {
		t.Fatal(err)
	}

	ss, err := identity.OpenSessionStore(stDir)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal:    "agent:mcp-client",
		Issuer:       "local-supervisor",
		KeyID:        keyRec.KeyID,
		Mode:         "CONFINED",
		Domain:       identity.DomainMCP,
		PolicyDigest: "sha256:pol1",
	}, 10*time.Minute, kr, now)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	if !sess.Authenticated || sess.State != identity.SessionActive {
		t.Fatalf("expected active authenticated session, got %+v", sess)
	}

	// Valid verification in MCP domain.
	if _, err := ss.Verify(sess.SessionID, identity.DomainMCP, "sha256:pol1", kr, true, now.Add(time.Minute)); err != nil {
		t.Fatalf("verify valid session: %v", err)
	}

	// Cross-domain rejection (installer trying to use MCP session).
	if _, err := ss.Verify(sess.SessionID, identity.DomainInstaller, "sha256:pol1", kr, true, now.Add(time.Minute)); !errors.Is(err, identity.ErrSessionDomain) {
		t.Fatalf("expected ErrSessionDomain, got %v", err)
	}

	// Policy digest mismatch rejected.
	if _, err := ss.Verify(sess.SessionID, identity.DomainMCP, "sha256:pol2", kr, true, now.Add(time.Minute)); !errors.Is(err, identity.ErrSessionPolicy) {
		t.Fatalf("expected ErrSessionPolicy, got %v", err)
	}

	// Clock rollback detection: now jumps 30s backward from last verified monotonic floor (12:01 -> 12:00:30).
	if _, err := ss.Verify(sess.SessionID, identity.DomainMCP, "sha256:pol1", kr, true, now.Add(30*time.Second)); !errors.Is(err, identity.ErrSessionClockRollback) {
		t.Fatalf("expected ErrSessionClockRollback, got %v", err)
	}

	// Expiration rejects once past TTL.
	if _, err := ss.Verify(sess.SessionID, identity.DomainMCP, "sha256:pol1", kr, true, now.Add(10*time.Minute)); !errors.Is(err, identity.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	// Create second session and revoke it across store reopen.
	sess2, err := ss.CreateSession(identity.SessionIdentity{
		Principal:    "agent:installer",
		Issuer:       "local-supervisor",
		Mode:         "CONFINED",
		Domain:       identity.DomainInstaller,
		PolicyDigest: "sha256:pol1",
	}, 10*time.Minute, kr, now.Add(11*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Transition(sess2.SessionID, identity.SessionRevoked, "admin revoked", now.Add(12*time.Minute)); err != nil {
		t.Fatal(err)
	}
	reopened, _ := identity.OpenSessionStore(stDir)
	if _, err := reopened.Verify(sess2.SessionID, identity.DomainInstaller, "sha256:pol1", kr, true, now.Add(13*time.Minute)); !errors.Is(err, identity.ErrSessionRevoked) {
		t.Fatalf("expected ErrSessionRevoked across restart, got %v", err)
	}

	// Unauthenticated correlation-only session fails requireAuthenticated=true.
	unauth, err := ss.CreateSession(identity.SessionIdentity{
		Principal:    "agent:anon",
		Mode:         "GATEWAY",
		Domain:       identity.DomainMCP,
		PolicyDigest: "sha256:pol1",
	}, 5*time.Minute, nil, now.Add(14*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if unauth.Authenticated {
		t.Fatal("expected unauthenticated session when no keyring/issuer")
	}
	if _, err := ss.Verify(unauth.SessionID, identity.DomainMCP, "sha256:pol1", kr, true, now.Add(14*time.Minute)); !errors.Is(err, identity.ErrSessionUnauth) {
		t.Fatalf("expected ErrSessionUnauth, got %v", err)
	}
}
