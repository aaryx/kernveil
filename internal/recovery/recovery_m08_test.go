package recovery_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/recovery"
	"github.com/aaryx/kernveil/internal/snapshot"
)

func TestRecovery_Mission08_NegativeAndValidationPaths(t *testing.T) {
	dir := t.TempDir()
	snaps, err := snapshot.Open(filepath.Join(dir, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.Open("", snaps); err == nil {
		t.Fatal("expected Open empty dir failure")
	}
	if _, err := recovery.Open(filepath.Join(dir, "rec"), nil); err == nil {
		t.Fatal("expected Open nil snapshot store failure")
	}
	var nilStore *recovery.Store
	if nilStore.Dir() != "" {
		t.Fatal("expected empty Dir on nil Store")
	}
	if _, err := nilStore.InspectPlan("rec-abc"); err == nil {
		t.Fatal("expected InspectPlan error on nil store")
	}

	rec, err := recovery.Open(filepath.Join(dir, "rec"), snaps)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(rec.Dir(), "rec") {
		t.Fatalf("unexpected rec.Dir() %q", rec.Dir())
	}
	if _, err := rec.InspectPlan("../bad"); !errors.Is(err, recovery.ErrPlanNotFound) {
		t.Fatalf("expected ErrPlanNotFound on bad id, got %v", err)
	}
	if _, err := rec.InspectPlan("kvplan-0000000000000000"); !errors.Is(err, recovery.ErrPlanNotFound) {
		t.Fatalf("expected ErrPlanNotFound on missing plan, got %v", err)
	}
	if _, err := rec.LoadJournal("../bad"); err == nil {
		t.Fatal("expected LoadJournal error on invalid plan id")
	}
	if plans, err := rec.ListPlans(); err != nil || len(plans) != 0 {
		t.Fatalf("expected empty ListPlans, got %+v err=%v", plans, err)
	}
	if _, err := rec.VerifyRecoveredState("kvplan-0000000000000000", snapshot.Limits{}); err == nil {
		t.Fatal("expected VerifyRecoveredState error on missing plan")
	}

	// Corrupt plan JSON triggers ErrPlanCorrupt on DecodePlan / InspectPlan.
	if _, err := recovery.DecodePlan([]byte(`{"schema_version":1,"plan_id":"kvplan-0123456789abcdef"}`)); !errors.Is(err, recovery.ErrPlanCorrupt) {
		t.Fatalf("expected ErrPlanCorrupt on missing/invalid digest, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(rec.Dir(), "plans", "kvplan-0123456789abcdef.json"), []byte(`{bad`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.InspectPlan("kvplan-0123456789abcdef"); !errors.Is(err, recovery.ErrPlanCorrupt) {
		t.Fatalf("expected ErrPlanCorrupt on corrupt persisted plan, got %v", err)
	}

	// CreatePlan rejects missing snapshot id, expired or missing TargetRoot.
	if _, err := rec.CreatePlan(recovery.CreatePlanInput{}); err == nil {
		t.Fatal("expected CreatePlan error on empty input")
	}

	// Expired plan rejected by PreviewPlan.
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(work, "a.txt"), []byte("1"), 0o600)
	snap, err := snaps.Create(snapshot.CreateInput{TargetRoot: work, SessionID: "kvs-rec08", Label: "pre", Now: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(work, "a.txt"), []byte("2"), 0o600)
	plan, err := rec.CreatePlan(recovery.CreatePlanInput{
		SnapshotID: snap.SnapshotID,
		TargetRoot: work,
		SessionID:  "kvs-rec08",
		TTL:        time.Minute,
		Now:        time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("CreatePlan failed: %v", err)
	}
	plans, err := rec.ListPlans()
	if err != nil || len(plans) != 1 {
		t.Fatalf("expected 1 valid plan in ListPlans (corrupt skipped or reported): plans=%d err=%v", len(plans), err)
	}
	if _, err := rec.VerifyRecoveredState(plan.PlanID, snapshot.Limits{}); err == nil {
		t.Fatal("expected VerifyRecoveredState mismatch before recovery apply")
	}
	prev, err := rec.PreviewPlan(plan.PlanID, snapshot.Limits{}, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	if err != nil || !prev.Expired || prev.Ready {
		t.Fatalf("expected PreviewPlan to report Expired=true and Ready=false, got %+v err=%v", prev, err)
	}
	if _, err := rec.ApplyPlan(nil, recovery.ApplyInput{PlanID: plan.PlanID, Now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}); !errors.Is(err, recovery.ErrApprovalRequired) {
		t.Fatalf("expected ApplyPlan ErrApprovalRequired before authz, got %v", err)
	}
}
