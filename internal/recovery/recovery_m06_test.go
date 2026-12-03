package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/snapshot"
)

func TestRecovery_PreviewInspectDeleteCreateRestoreAndConflicts(t *testing.T) {
	env := newRecoveryEnv(t)

	// Baseline: keep.txt, modify.txt, nested/sub.txt.
	if err := os.MkdirAll(filepath.Join(env.ws, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(env.ws, "modify.txt"), []byte("v1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(env.ws, "nested", "sub.txt"), []byte("sub\n"), 0o600)

	snap, err := env.snaps.Create(snapshot.CreateInput{
		TargetRoot: env.ws, SessionID: env.sessionID, Label: "base", Now: env.now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Mutate workspace: modify file, delete nested/sub.txt & nested dir, create stray file.
	_ = os.WriteFile(filepath.Join(env.ws, "modify.txt"), []byte("v2\n"), 0o600)
	_ = os.RemoveAll(filepath.Join(env.ws, "nested"))
	_ = os.WriteFile(filepath.Join(env.ws, "extra.txt"), []byte("stray\n"), 0o600)

	plan, err := env.rec.CreatePlan(CreatePlanInput{
		SnapshotID: snap.SnapshotID, TargetRoot: env.ws, SessionID: env.sessionID,
		AuditJournal: env.auditLog, Now: env.now,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, err := env.rec.InspectPlan(plan.PlanID); err != nil {
		t.Fatalf("InspectPlan: %v", err)
	}
	if listed, err := env.rec.ListPlans(); err != nil || len(listed) != 1 {
		t.Fatalf("ListPlans: err=%v len=%d", err, len(listed))
	}

	prev, err := env.rec.PreviewPlan(plan.PlanID, snapshot.Limits{}, env.now)
	if err != nil || !prev.Ready || len(prev.Conflicts) != 0 {
		t.Fatalf("expected clean preview Ready=true, got prev=%+v err=%v", prev, err)
	}

	// External modification after planning creates conflict on PreviewPlan & refuses ApplyPlan blind overwrite!
	_ = os.WriteFile(filepath.Join(env.ws, "modify.txt"), []byte("external-edit\n"), 0o600)
	prevConflict, err := env.rec.PreviewPlan(plan.PlanID, snapshot.Limits{}, env.now)
	if err != nil || prevConflict.Ready || len(prevConflict.Conflicts) == 0 {
		t.Fatalf("expected conflict after external edit, got prev=%+v err=%v", prevConflict, err)
	}

	req, err := env.approvals.CreateRequest(approval.CreateInput{
		Principal:      "agent",
		SessionID:      env.sessionID,
		Domain:         "filesystem_recovery",
		TargetSummary:  env.ws,
		RequestedScope: "recover:" + plan.PlanID,
		Action: capabilitytoken.ActionSpec{
			Domain: "filesystem_recovery", SessionID: env.sessionID, PolicyDigest: "sha256:pol-rec",
			RecoveryPlanID: plan.PlanID, RecoveryPlanDigest: plan.PlanDigest,
			TargetRoot: plan.TargetRoot, SnapshotID: plan.SnapshotID,
			ExpectedPostStateDigest: plan.ExpectedPostStateDigest,
		},
	}, env.now)
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := env.approvals.Approve(req.RequestID, env.issuer, env.keyID, "human", "kernveil-recovery", "ok", 0, env.kr, env.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: plan.PlanID, SessionID: env.sessionID, Principal: "agent",
		PolicyDigest: "sha256:pol-rec", AuthService: env.authSvc, ApprovalID: req.RequestID,
		CapabilityToken: &tok, Now: env.now,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict before claiming token/overwriting, got %v", err)
	}

	// Re-plan cleanly and execute full recovery (restore content + remove extra + recreate dir & sub.txt).
	plan2, err := env.rec.CreatePlan(CreatePlanInput{
		SnapshotID: snap.SnapshotID, TargetRoot: env.ws, SessionID: env.sessionID,
		AuditJournal: env.auditLog, Now: env.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	req2, err := env.approvals.CreateRequest(approval.CreateInput{
		Principal:      "agent",
		SessionID:      env.sessionID,
		Domain:         "filesystem_recovery",
		TargetSummary:  env.ws,
		RequestedScope: "recover:" + plan2.PlanID,
		Action: capabilitytoken.ActionSpec{
			Domain: "filesystem_recovery", SessionID: env.sessionID, PolicyDigest: "sha256:pol-rec",
			RecoveryPlanID: plan2.PlanID, RecoveryPlanDigest: plan2.PlanDigest,
			TargetRoot: plan2.TargetRoot, SnapshotID: plan2.SnapshotID,
			ExpectedPostStateDigest: plan2.ExpectedPostStateDigest,
		},
	}, env.now)
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := env.approvals.Approve(req2.RequestID, env.issuer, env.keyID, "human", "kernveil-recovery", "ok", 0, env.kr, env.now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: plan2.PlanID, SessionID: env.sessionID, Principal: "agent",
		PolicyDigest: "sha256:pol-rec", AuthService: env.authSvc, ApprovalID: req2.RequestID,
		CapabilityToken: &tok2, Now: env.now,
	})
	if err != nil || !res.Verified {
		t.Fatalf("expected full verified recovery across modify/delete/create/dir, got res=%+v err=%v", res, err)
	}
	if res.Journal.PlanID != plan2.PlanID || len(res.Journal.AppliedOps) == 0 {
		t.Fatalf("unexpected recovery journal: %+v", res.Journal)
	}
}
