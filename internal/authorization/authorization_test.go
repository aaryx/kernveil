package authorization_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/policy"
)

func TestAuthorizeActionFullLifecycleAndAuditFailureAbort(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(dir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}
	sessStore, err := identity.OpenSessionStore(filepath.Join(dir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessStore.CreateSession(identity.SessionIdentity{
		Principal:    "agent-mcp",
		Issuer:       "local-operator",
		Mode:         config.ModeGateway,
		Domain:       identity.DomainMCP,
		PolicyDigest: "sha256:pol-xyz",
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	appStore, err := approval.Open(filepath.Join(dir, "approvals"), 16)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	journal, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	svc := authorization.NewService(kr, sessStore, appStore, journal)
	svc.RequireSession = true
	clock := now
	svc.Now = func() time.Time { return clock }

	req := authorization.ActionRequest{
		Domain:          capabilitytoken.DomainMCP,
		Principal:       "agent-mcp",
		SessionID:       sess.SessionID,
		Audience:        "kernveil-mcp",
		ActionCategory:  "mcp_tool_call",
		ServerID:        "srv",
		TargetSummary:   "srv/fs_write",
		ToolName:        "fs_write",
		PolicyVersion:   "1",
		PolicyDigest:    "sha256:pol-xyz",
		Mode:            config.ModeGateway,
		RequireApproval: true,
		Action: capabilitytoken.ActionSpec{
			Domain:       capabilitytoken.DomainMCP,
			SessionID:    sess.SessionID,
			PolicyDigest: "sha256:pol-xyz",
			ServerID:     "srv",
			ToolName:     "fs_write",
			Args:         map[string]any{"path": "./workspace/file.txt"},
		},
		RedactedSummary: map[string]string{"path": "./workspace/file.txt"},
	}

	// Step 1: Without approval ID, service creates durable PENDING request and denies fail-closed.
	d1, err := svc.AuthorizeAction(context.Background(), req)
	if err != nil || d1.Authorized || d1.ReasonCode != policy.ReasonApprovalRequired || d1.ApprovalID == "" {
		t.Fatalf("expected fail-closed APPROVAL_REQUIRED with created request id, got %+v err=%v", d1, err)
	}

	// Step 2: Claim while still pending denies fail-closed.
	reqWithID := req
	reqWithID.ApprovalID = d1.ApprovalID
	d2, err := svc.AuthorizeAction(context.Background(), reqWithID)
	if err == nil || d2.Authorized || d2.ReasonCode != policy.ReasonApprovalPending {
		t.Fatalf("expected APPROVAL_PENDING, got %+v err=%v", d2, err)
	}

	// Step 3: Approve and verify exact single-use claim succeeds once.
	clock = now.Add(time.Second)
	_, _, err = appStore.Approve(d1.ApprovalID, "local-operator", "", "human-reviewer", "kernveil-mcp", "ok", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}
	clock = now.Add(2 * time.Second)
	d3, err := svc.AuthorizeAction(context.Background(), reqWithID)
	if err != nil || !d3.Authorized || d3.CapabilityID == "" || d3.KeyID == "" {
		t.Fatalf("expected authorized claim, got %+v err=%v", d3, err)
	}

	// Step 4: Replay fails closed.
	clock = now.Add(3 * time.Second)
	d4, err := svc.AuthorizeAction(context.Background(), reqWithID)
	if err == nil || d4.Authorized || d4.ReasonCode != policy.ReasonApprovalAlreadyConsumed {
		t.Fatalf("expected APPROVAL_ALREADY_CONSUMED on replay, got %+v err=%v", d4, err)
	}

	// Step 5: Audit failure AFTER claim aborts execution and marks OUTCOME_UNKNOWN.
	r2, _ := svc.AuthorizeAction(context.Background(), req)
	clock = now.Add(4 * time.Second)
	_, _, err = appStore.Approve(r2.ApprovalID, "local-operator", "", "human-reviewer", "kernveil-mcp", "ok", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}
	_ = journal.Close()
	clock = now.Add(5 * time.Second)
	reqClosed := req
	reqClosed.ApprovalID = r2.ApprovalID
	d5, err := svc.AuthorizeAction(context.Background(), reqClosed)
	if err == nil || d5.Authorized || d5.ReasonCode != policy.ReasonApprovalStorageUnavailable {
		t.Fatalf("expected closed journal to abort authorization cleanly, got %+v err=%v", d5, err)
	}
	stored, err := appStore.Get(r2.ApprovalID, now.Add(6*time.Second))
	if err != nil || stored.Status != approval.StatusOutcomeUnknown {
		t.Fatalf("expected aborted post-claim request marked OUTCOME_UNKNOWN, got %+v err=%v", stored, err)
	}

	// Verify intact audit chain.
	vr, err := audit.VerifyFile(auditPath)
	if err != nil || !vr.Valid || vr.RecordCount < 4 {
		t.Fatalf("expected valid hash chain across authz lifecycle: vr=%+v err=%v", vr, err)
	}
}
