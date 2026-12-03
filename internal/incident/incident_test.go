package incident

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/checkpoint"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestReconstructEndToEndAndTamperDetection(t *testing.T) {
	base := t.TempDir()
	jPath := filepath.Join(base, "audit.jsonl")
	sessDir := filepath.Join(base, "sessions")
	appDir := filepath.Join(base, "approvals")
	krDir := filepath.Join(base, "keyring")
	cpPath := filepath.Join(base, "checkpoint.json")

	now := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	kr, err := keyring.Open(krDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = kr.Init("local-authority", now)
	if err != nil {
		t.Fatal(err)
	}
	chkKey, err := kr.InitWithPurpose("audit-chk", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatal(err)
	}

	ss, err := identity.OpenSessionStore(sessDir)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal:    "agent-x",
		Issuer:       "local-authority",
		Mode:         "enforce",
		Domain:       identity.DomainRecovery,
		PolicyDigest: "sha256:p1",
	}, time.Hour, kr, now)
	if err != nil {
		t.Fatal(err)
	}

	as, err := approval.Open(appDir, 16)
	if err != nil {
		t.Fatal(err)
	}
	appRec, err := as.CreateRequest(approval.CreateInput{
		Principal:      "agent-x",
		SessionID:      sess.SessionID,
		Domain:         identity.DomainRecovery,
		TargetSummary:  "/workspace",
		RequestedScope: "filesystem_recovery:/workspace",
		TTL:            15 * time.Minute,
		Action: capabilitytoken.ActionSpec{
			Domain:             identity.DomainRecovery,
			SessionID:          sess.SessionID,
			PolicyDigest:       "sha256:p1",
			RecoveryPlanID:     "kvplan-001122334455",
			RecoveryPlanDigest: "sha256:plan1",
			TargetRoot:         "/workspace",
			SnapshotID:         "kvsnap-001122334455",
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Append(context.Background(), audit.EventInput{
		SessionID:      sess.SessionID,
		ActionCategory: "snapshot",
		TargetIdentity: "/workspace",
		Decision:       "ALLOW",
		ReasonCode:     "CAPTURED",
		Outcome:        audit.OutcomeSnapshotCaptured,
		Mode:           "enforce",
		SnapshotID:     "kvsnap-001122334455",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Append(context.Background(), audit.EventInput{
		SessionID:      sess.SessionID,
		ActionCategory: "filesystem_recovery",
		TargetIdentity: "/workspace",
		Decision:       "ALLOW",
		ReasonCode:     "VERIFIED",
		Outcome:        audit.OutcomeRecoveryVerified,
		Mode:           "enforce",
		ApprovalID:     appRec.RequestID,
		SnapshotID:     "kvsnap-001122334455",
		RecoveryPlanID: "kvplan-001122334455",
	}); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()

	if _, err := checkpoint.Create(jPath, kr, "audit-chk", chkKey.KeyID, cpPath, now); err != nil {
		t.Fatal(err)
	}

	rep, err := Reconstruct(ReconstructInput{
		JournalPath:    jPath,
		CheckpointPath: cpPath,
		SessionDir:     sessDir,
		ApprovalDir:    appDir,
		KeyringStore:   kr,
		Filter:         audit.QueryFilter{SessionID: sess.SessionID},
		Now:            now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Reconstruct: %v", err)
	}
	if !rep.AuditChainValid || !rep.CheckpointVerified || rep.Classification != ClassRecoveryVerified {
		t.Fatalf("unexpected reconstruction report: %+v", rep)
	}
	if len(rep.Sessions) != 1 || len(rep.Approvals) != 1 || len(rep.Timeline) != 2 {
		t.Fatalf("expected correlated session/approval/timeline, got sess=%d app=%d timeline=%d", len(rep.Sessions), len(rep.Approvals), len(rep.Timeline))
	}
	txt := FormatReportText(rep) + "\n" + FormatTimelineText(rep)
	if !strings.Contains(txt, "RECOVERY_VERIFIED") || !strings.Contains(txt, "kvplan-001122334455") {
		t.Fatalf("formatted report missing key details:\n%s", txt)
	}

	// Corrupt journal must immediately produce AUDIT_INTEGRITY_ALERT and fail closed.
	raw, _ := os.ReadFile(jPath)
	_ = os.WriteFile(jPath, []byte(strings.Replace(string(raw), "CAPTURED", "TAMPERED", 1)), 0o600)
	badRep, badErr := Reconstruct(ReconstructInput{JournalPath: jPath, Now: now})
	if badErr == nil || badRep.Classification != ClassAuditIntegrityAlert {
		t.Fatalf("expected AUDIT_INTEGRITY_ALERT on tampered journal, got cls=%s err=%v", badRep.Classification, badErr)
	}
}

func TestReconstructClassificationsAndGaps(t *testing.T) {
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	makeLog := func(evts ...audit.EventInput) string {
		p := filepath.Join(t.TempDir(), "audit.jsonl")
		j, err := audit.OpenJournal(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evts {
			if _, err := j.Append(context.Background(), e); err != nil {
				t.Fatal(err)
			}
		}
		_ = j.Close()
		return p
	}

	// Empty filter -> INCOMPLETE_EVIDENCE
	pClean := makeLog(audit.EventInput{SessionID: "kvs-1122334455667788", ActionCategory: "mcp_tool_call", TargetIdentity: "t1", Decision: "ALLOW", ReasonCode: "OK", Outcome: audit.OutcomeSucceeded, Mode: "enforce"})
	r0, err := Reconstruct(ReconstructInput{JournalPath: pClean, Filter: audit.QueryFilter{SessionID: "kvs-0000000000000000"}, Now: now})
	if err != nil || r0.Classification != ClassIncompleteEvidence {
		t.Fatalf("expected INCOMPLETE_EVIDENCE, got %+v err=%v", r0.Classification, err)
	}
	rClean, err := Reconstruct(ReconstructInput{JournalPath: pClean, Now: now})
	if err != nil || rClean.Classification != ClassClean {
		t.Fatalf("expected CLEAN_EXECUTION, got %+v err=%v", rClean.Classification, err)
	}

	// Denied policy
	pDeny := makeLog(audit.EventInput{SessionID: "kvs-1122334455667788", ActionCategory: "mcp_tool_call", TargetIdentity: "t1", Decision: "DENY", ReasonCode: "POLICY_DENIED", Outcome: audit.OutcomeDenied, Mode: "enforce"})
	rDeny, _ := Reconstruct(ReconstructInput{JournalPath: pDeny, Now: now})
	if rDeny.Classification != ClassDenied {
		t.Fatalf("expected DENIED_POLICY, got %s", rDeny.Classification)
	}

	// Auth failure
	pAuth := makeLog(audit.EventInput{SessionID: "kvs-1122334455667788", ActionCategory: "approval", TargetIdentity: "t1", Decision: "DENY", ReasonCode: "CAP_FAIL", Outcome: audit.OutcomeCapabilityRejected, Mode: "enforce"})
	rAuth, _ := Reconstruct(ReconstructInput{JournalPath: pAuth, Now: now})
	if rAuth.Classification != ClassAuthFailure {
		t.Fatalf("expected CAPABILITY_OR_APPROVAL_FAILURE, got %s", rAuth.Classification)
	}

	// Recovery partial / outcome unknown
	pPart := makeLog(audit.EventInput{SessionID: "kvs-1122334455667788", ActionCategory: "filesystem_recovery", TargetIdentity: "/ws", Decision: "DENY", ReasonCode: "PARTIAL", Outcome: audit.OutcomeOutcomeUnknown, Mode: "enforce"})
	rPart, _ := Reconstruct(ReconstructInput{JournalPath: pPart, Now: now})
	if rPart.Classification != ClassRecoveryPartialOrConflict || len(rPart.UnknownGaps) == 0 {
		t.Fatalf("expected RECOVERY_PARTIAL_OR_CONFLICT, got %s", rPart.Classification)
	}
}
