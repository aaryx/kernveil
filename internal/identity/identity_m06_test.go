package identity_test

import (
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestSessionStore_InspectListExpireAndMalformed(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	kr, err := keyring.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops-id", now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	s1, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent1", Issuer: "ops-id", Mode: config.ModeGateway,
		Domain: identity.DomainMCP, PolicyDigest: "sha256:p1",
	}, 10*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ss.Inspect(s1.SessionID, now); err != nil || got.SessionID != s1.SessionID {
		t.Fatalf("Inspect failed: err=%v got=%+v", err, got)
	}
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:p1", kr, true, now); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	// Expired session rejects cleanly.
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:p1", kr, true, now.Add(time.Hour)); err == nil {
		t.Fatal("expected expired session rejection")
	}
	// Domain / policy / clock rollback mismatches reject cleanly.
	if _, err := ss.Verify(s1.SessionID, identity.DomainInstaller, "sha256:p1", kr, true, now); err == nil {
		t.Fatal("expected domain mismatch rejection")
	}
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:other", kr, true, now); err == nil {
		t.Fatal("expected policy mismatch rejection")
	}
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:p1", kr, true, now.Add(-time.Minute)); err == nil {
		t.Fatal("expected clock rollback rejection")
	}
	if list, err := ss.List(now); err != nil || len(list) != 1 {
		t.Fatalf("List failed: err=%v len=%d", err, len(list))
	}
	if _, err := ss.Inspect("kvs-invalid", now); err == nil {
		t.Fatal("expected invalid session id rejection")
	}
}
