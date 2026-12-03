package identity_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestSessionStoreCoverageAndErrorBranches(t *testing.T) {
	now := time.Date(2026, 8, 2, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(dir, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops", now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(filepath.Join(dir, "ss"))
	if err != nil {
		t.Fatal(err)
	}

	// Validation errors on CreateSession.
	if _, err := ss.CreateSession(identity.SessionIdentity{}, time.Minute, kr, now); err == nil {
		t.Fatal("expected empty fields rejection")
	}
	if _, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "a", Mode: "GATEWAY", Domain: "unknown-domain", PolicyDigest: "sha256:1",
	}, time.Minute, kr, now); !errors.Is(err, identity.ErrSessionDomain) {
		t.Fatalf("expected ErrSessionDomain, got %v", err)
	}
	if _, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "a", Mode: "GATEWAY", Domain: identity.DomainMCP, PolicyDigest: "sha256:1",
	}, 48*time.Hour, kr, now); err == nil {
		t.Fatal("expected excessive lifetime rejection")
	}

	// Unauthenticated session permitted when requireAuthenticated=false, rejected when true.
	unauth, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "local-dev", Mode: "GATEWAY", Domain: identity.DomainMCP, PolicyDigest: "sha256:p1",
	}, 10*time.Minute, nil, now)
	if err != nil || unauth.Authenticated {
		t.Fatalf("expected unauthenticated session cleanly created, got %+v err=%v", unauth, err)
	}
	if _, err := ss.Verify(unauth.SessionID, identity.DomainMCP, "sha256:p1", kr, false, now.Add(time.Second)); err != nil {
		t.Fatalf("expected unauthenticated session pass when requireAuthenticated=false: %v", err)
	}
	if _, err := ss.Verify(unauth.SessionID, identity.DomainMCP, "sha256:p1", kr, true, now.Add(time.Second)); !errors.Is(err, identity.ErrSessionUnauth) {
		t.Fatalf("expected ErrSessionUnauth when requireAuthenticated=true, got %v", err)
	}

	// List sessions & Inspect missing & Transition to TERMINATED.
	all, err := ss.List(now.Add(2 * time.Second))
	if err != nil || len(all) != 1 {
		t.Fatalf("List expected 1 session, got %d err=%v", len(all), err)
	}
	if _, err := ss.Inspect("kvs-999999999999999999999999", now); !errors.Is(err, identity.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
	if _, err := ss.Inspect("bad-id", now); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
	term, err := ss.Transition(unauth.SessionID, identity.SessionTerminated, "done", now.Add(3*time.Second))
	if err != nil || term.State != identity.SessionTerminated {
		t.Fatalf("Transition failed: %+v err=%v", term, err)
	}
	if _, err := ss.Verify(unauth.SessionID, identity.DomainMCP, "sha256:p1", kr, false, now.Add(4*time.Second)); !errors.Is(err, identity.ErrSessionTerminated) {
		t.Fatalf("expected ErrSessionTerminated, got %v", err)
	}

	// Corrupt session JSON fails closed.
	_ = os.WriteFile(filepath.Join(dir, "ss", "identity-sessions", unauth.SessionID+".json"), []byte("{corrupt"), 0o600)
	if _, err := ss.Inspect(unauth.SessionID, now.Add(5*time.Second)); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid on corrupt file, got %v", err)
	}
}

func FuzzDecodeSessionIdentity(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"session_id":"kvs-111111111111111111111111","principal":"a","mode":"GATEWAY","domain":"mcp_tool_call","policy_digest":"sha256:1","state":"ACTIVE","created_at_utc":"2026-08-02T09:00:00Z","expires_at_utc":"2026-08-02T09:10:00Z"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`corrupt`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var rec identity.SessionIdentity
		err := identity.DecodeSessionIdentity(data, &rec)
		if err == nil && rec.SchemaVersion != identity.SessionSchemaVersion {
			t.Fatalf("accepted wrong schema version %d", rec.SchemaVersion)
		}
	})
}
