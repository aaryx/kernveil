package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestSessionStore_M081_TransitionsClockFloorDeleteAndCorruption(t *testing.T) {
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	tmp := t.TempDir()
	kr, err := keyring.Open(filepath.Join(tmp, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops-id", now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(filepath.Join(tmp, "sess"))
	if err != nil {
		t.Fatal(err)
	}

	// Empty session store lists zero sessions cleanly.
	if list, lerr := ss.List(now); lerr != nil || len(list) != 0 {
		t.Fatalf("expected empty List, got err=%v len=%d", lerr, len(list))
	}

	// Invalid inputs to CreateSession fail closed.
	for _, bad := range []identity.SessionIdentity{
		{Principal: "a", Mode: config.ModeGateway, Domain: "BAD", PolicyDigest: "sha256:p"},
		{Principal: "", Mode: config.ModeGateway, Domain: identity.DomainMCP, PolicyDigest: "sha256:p"},
		{SessionID: "../bad", Principal: "a", Mode: config.ModeGateway, Domain: identity.DomainMCP, PolicyDigest: "sha256:p"},
	} {
		if _, err := ss.CreateSession(bad, 5*time.Minute, kr, now); err == nil {
			t.Errorf("expected CreateSession failure for %+v", bad)
		}
	}
	if _, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "a", Issuer: "ops-id", Mode: config.ModeGateway, Domain: identity.DomainMCP, PolicyDigest: "sha256:p",
	}, 0, kr, now); err == nil {
		t.Fatal("expected zero TTL rejection")
	}

	s1, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent-s", Issuer: "ops-id", Mode: config.ModeGateway,
		Domain: identity.DomainMCP, PolicyDigest: "sha256:p",
	}, 15*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}

	// Delete clock-floor.json while s1 exists -> Verify MUST STILL enforce rollback against max(Created/Updated)!
	_ = os.Remove(filepath.Join(tmp, "sess", "clock-floor.json"))
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:p", kr, true, now.Add(-time.Minute)); !errors.Is(err, identity.ErrSessionClockRollback) {
		t.Fatalf("expected ErrSessionClockRollback even after clock-floor.json deleted, got %v", err)
	}

	// Corrupt clock-floor.json fails closed.
	_ = os.WriteFile(filepath.Join(tmp, "sess", "clock-floor.json"), []byte("{corrupt"), 0o600)
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:p", kr, true, now); err == nil {
		t.Fatal("expected corrupt clock-floor rejection")
	}
	_ = os.Remove(filepath.Join(tmp, "sess", "clock-floor.json"))

	// Transition unsupported state & irreversible REVOKED -> EXPIRED refusal.
	if _, err := ss.Transition(s1.SessionID, "BOGUS", "r", now); err == nil {
		t.Fatal("expected unsupported transition error")
	}
	if _, err := ss.Transition(s1.SessionID, identity.SessionRevoked, "compromised", now); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Transition(s1.SessionID, identity.SessionExpired, "relax", now); !errors.Is(err, identity.ErrSessionRevoked) {
		t.Fatalf("expected terminal REVOKED refusal, got %v", err)
	}
	if _, err := ss.Verify(s1.SessionID, identity.DomainMCP, "sha256:p", kr, true, now); !errors.Is(err, identity.ErrSessionRevoked) {
		t.Fatalf("expected ErrSessionRevoked from Verify, got %v", err)
	}

	// DecodeSessionIdentity trailing tokens and bad schema fail closed.
	var dst identity.SessionIdentity
	if err := identity.DecodeSessionIdentity([]byte(`{"schema_version":1,"session_id":"kvs-0123456789abcdef","domain":"mcp_tool_call"}{"trailing":1}`), &dst); err == nil {
		t.Fatal("expected trailing tokens error")
	}
}
