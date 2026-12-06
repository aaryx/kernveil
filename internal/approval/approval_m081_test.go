package approval_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestApproval_M081_ClaimInspectionCorruptionAndClockRollback(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)

	kr, err := keyring.Open(filepath.Join(tmp, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-op", now); err != nil {
		t.Fatal(err)
	}
	appDir := filepath.Join(tmp, "approvals")
	st, err := approval.Open(appDir, 16)
	if err != nil {
		t.Fatal(err)
	}
	if st.Dir() == "" {
		t.Fatal("expected non-empty Dir()")
	}

	spec := capabilitytoken.ActionSpec{
		Domain:       identity.DomainMCP,
		SessionID:    "kvs-a1",
		PolicyDigest: "sha256:pol1",
		ServerID:     "srv",
		ToolName:     "tool",
		Args:         map[string]any{"k": "v"},
	}
	req, err := st.CreateRequest(approval.CreateInput{
		Principal:     "agent-1",
		SessionID:     "kvs-a1",
		Domain:        identity.DomainMCP,
		TargetSummary: "srv/tool",
		Action:        spec,
		TTL:           10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Self-approval denied even across Deny/Approve boundaries.
	if _, _, err := st.Approve(req.RequestID, "local-op", "", "agent-1", "kernveil-mcp", "self", 5*time.Minute, kr, now); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("expected ErrSelfApproval, got %v", err)
	}
	approved, tok, err := st.Approve(req.RequestID, "local-op", "", "human", "kernveil-mcp", "ok", 5*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}

	// Clock rollback in ClaimSingleUse or RevokeTarget is rejected fail closed.
	expect := approval.ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience: "kernveil-mcp", SessionID: "kvs-a1", Domain: identity.DomainMCP, PolicyDigest: "sha256:pol1",
			ServerID: "srv", ToolName: "tool", Action: spec,
		},
	}
	if _, _, err := st.ClaimSingleUse(approved.RequestID, &tok, expect, kr, now.Add(-time.Minute)); !errors.Is(err, approval.ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback in ClaimSingleUse, got %v", err)
	}

	receipt, _, err := st.ClaimSingleUse(approved.RequestID, &tok, expect, kr, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if claimed, cerr := st.InspectClaim(tok.CapabilityID); cerr != nil || claimed.CapabilityID != tok.CapabilityID {
		t.Fatalf("expected InspectClaim success after claim, got err=%v claimed=%+v", cerr, claimed)
	}
	if _, cerr := st.InspectClaim("invalid/../../id"); cerr == nil {
		t.Fatal("InspectClaim accepted invalid capability ID")
	}

	// Replay is blocked with ErrAlreadyConsumed.
	if _, _, err := st.ClaimSingleUse(approved.RequestID, &tok, expect, kr, now.Add(2*time.Second)); !errors.Is(err, approval.ErrAlreadyConsumed) {
		t.Fatalf("expected ErrAlreadyConsumed on second claim, got %v", err)
	}

	// RecordOutcome transitions terminal status cleanly.
	if _, err := st.RecordOutcome(receipt, approval.StatusCompleted, "done", now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}

	// RevokeTarget rejects unsupported kind, empty id, and clock rollback.
	if err := st.RevokeTarget("badkind", "x", "human", "r", now.Add(4*time.Second)); err == nil {
		t.Fatal("expected unsupported revocation kind error")
	}
	if err := st.RevokeTarget("approval", "", "human", "r", now.Add(4*time.Second)); err == nil {
		t.Fatal("expected empty id error")
	}
	if err := st.RevokeTarget("approval", "kva-x", "human", "r", now.Add(-time.Minute)); !errors.Is(err, approval.ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback in RevokeTarget, got %v", err)
	}

	// Corrupt request JSON triggers ErrCorruptState on Get.
	if err := os.WriteFile(filepath.Join(st.Dir(), "requests", approved.RequestID+".json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(approved.RequestID, now.Add(5*time.Second)); err == nil {
		t.Fatal("expected corrupt request JSON error")
	}
}
