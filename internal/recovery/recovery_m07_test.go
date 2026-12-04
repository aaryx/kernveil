package recovery

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/aaryx/kernveil/internal/snapshot"
)

func TestRecovery_DirAndNegativePlanErrors(t *testing.T) {
	env := newRecoveryEnv(t)
	if env.rec.Dir() == "" {
		t.Fatalf("expected non-empty recovery Dir()")
	}
	if _, err := env.rec.CreatePlan(CreatePlanInput{}); err == nil {
		t.Fatalf("expected error on empty CreatePlanInput")
	}
	if _, err := env.rec.CreatePlan(CreatePlanInput{
		SnapshotID: "snap-missing", TargetRoot: env.ws, SessionID: env.sessionID,
		AuditJournal: env.auditLog, Now: env.now,
	}); err == nil {
		t.Fatalf("expected error on nonexistent snapshot ID")
	}
	if _, err := env.rec.InspectPlan("nonexistent-plan"); err == nil {
		t.Fatalf("expected error inspecting missing plan")
	}
	if _, err := env.rec.PreviewPlan("nonexistent-plan", snapshot.Limits{}, env.now); err == nil {
		t.Fatalf("expected error previewing missing plan")
	}
	if _, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: "nonexistent-plan",
	}); err == nil {
		t.Fatalf("expected error applying missing plan")
	}

	// Corrupt snapshot target root mismatch check
	snap, err := env.snaps.Create(snapshot.CreateInput{
		TargetRoot: env.ws, SessionID: env.sessionID, Label: "m07", Now: env.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	otherRoot := filepath.Join(t.TempDir(), "other")
	if _, err := env.rec.CreatePlan(CreatePlanInput{
		SnapshotID: snap.SnapshotID, TargetRoot: otherRoot, SessionID: env.sessionID,
		AuditJournal: env.auditLog, Now: env.now,
	}); err == nil {
		t.Fatalf("expected error when TargetRoot differs from snapshot TargetRoot")
	}
}
