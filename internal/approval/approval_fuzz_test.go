package approval_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
)

func TestApprovalStoreListingRevocationKindsAndErrors(t *testing.T) {
	kr, store, _, appDir, now := setupApprovalHarness(t, 0)
	if store.Dir() != filepath.Clean(appDir) {
		t.Fatalf("unexpected Dir(): %q", store.Dir())
	}

	r1, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", map[string]any{"k": 1}), now)
	if err != nil {
		t.Fatal(err)
	}
	listAll, err := store.List("", now.Add(time.Second))
	if err != nil || len(listAll) != 1 {
		t.Fatalf("List all expected 1, got %d err=%v", len(listAll), err)
	}
	listPending, err := store.List(approval.StatusPending, now.Add(time.Second))
	if err != nil || len(listPending) != 1 {
		t.Fatalf("List pending expected 1, got %d err=%v", len(listPending), err)
	}
	listApproved, err := store.List(approval.StatusApproved, now.Add(time.Second))
	if err != nil || len(listApproved) != 0 {
		t.Fatalf("List approved expected 0, got %d err=%v", len(listApproved), err)
	}

	// Revocations across session, key, and fingerprint block claims.
	_, tok1, err := store.Approve(r1.RequestID, "local-operator", "", "alice", "kernveil-mcp", "ok", 5*time.Minute, kr, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Approve(r1.RequestID, "local-operator", "", "alice", "kernveil-mcp", "ok", 5*time.Minute, kr, now.Add(3*time.Second)); !errors.Is(err, approval.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition re-approving approved request, got %v", err)
	}
	if _, err := store.Deny(r1.RequestID, "bob", "too late", now.Add(3*time.Second)); !errors.Is(err, approval.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition denying approved request, got %v", err)
	}
	if err := store.RevokeTarget("fingerprint", "sha256:tool-fp", "sec", "drift", now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	if rev, err := store.IsRevoked("", tok1.CapabilityID, "", "", "sha256:tool-fp"); err != nil || !rev {
		t.Fatalf("expected fingerprint revocation match")
	}
	if err := store.RevokeTarget("bad-kind", "id", "sec", "r", now); err == nil {
		t.Fatal("expected unsupported revocation kind error")
	}

	// Invalid RecordOutcome status rejected cleanly.
	if _, err := store.RecordOutcome(approval.ClaimReceipt{RequestID: r1.RequestID}, "PENDING", "bad", now.Add(5*time.Second)); !errors.Is(err, approval.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition for non-terminal outcome, got %v", err)
	}
	if _, err := store.Get("bad-req-id", now); err == nil {
		t.Fatal("expected error for invalid request id")
	}
	if _, err := store.Get("kva-999999999999999999999999", now.Add(6*time.Second)); !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	_ = capabilitytoken.ErrActionMismatch
}

func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"request_id":"kva-111111111111111111111111","principal":"a","session_id":"kvs-1","domain":"mcp_tool_call","target_summary":"t","policy_digest":"p","requested_scope":"s","action_spec":{"domain":"mcp_tool_call"},"action_digest":"d","status":"PENDING","created_at_utc":"t1","expires_at_utc":"t2","updated_at_utc":"t1"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := approval.DecodeRequest(data)
		if err == nil && rec.SchemaVersion != approval.SchemaVersion {
			t.Fatalf("unexpected schema version %d", rec.SchemaVersion)
		}
	})
}
