package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/snapshot"
)

func TestRecovery_M081_MoreCoverageErrorsAndFaults(t *testing.T) {
	// 1. CreatePlan error branches (nil store, bad snapshot, mismatched target root, excessive TTL).
	var nilStore *Store
	if _, err := nilStore.CreatePlan(CreatePlanInput{SnapshotID: "kvsnap-1"}); err == nil {
		t.Fatal("expected nil store error")
	}
	env := newRecoveryEnv(t)
	if _, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: "kvsnap-missing"}); err == nil {
		t.Fatal("expected missing snapshot error")
	}
	doc := filepath.Join(env.ws, "a.txt")
	_ = os.WriteFile(doc, []byte("hello"), 0o600)
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	otherRoot := t.TempDir()
	if _, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, TargetRoot: otherRoot}); err == nil {
		t.Fatal("expected mismatched target_root error")
	}
	if _, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, TTL: MaxPlanTTL + time.Second}); err == nil {
		t.Fatal("expected excessive TTL error")
	}

	// 2. LoadJournal error paths (missing, corrupt JSON), InspectPlan corrupt/digest mismatch.
	if _, err := env.rec.LoadJournal("kvplan-missing"); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("expected ErrPlanNotFound for invalid/missing id, got %v", err)
	}
	_ = os.WriteFile(doc, []byte("changed"), 0o600)
	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	// Overwrite plan's run journal with invalid JSON -> LoadJournal error.
	_ = os.WriteFile(filepath.Join(env.rec.runsDir(), plan.PlanID+".run.json"), []byte("{bad-json"), 0o600)
	if _, err := env.rec.LoadJournal(plan.PlanID); err == nil {
		t.Fatal("expected error loading corrupt run journal")
	}
	// Check LoadJournal missing valid plan ID.
	_ = os.Remove(filepath.Join(env.rec.runsDir(), plan.PlanID+".run.json"))
	if _, err := env.rec.LoadJournal(plan.PlanID); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("expected ErrPlanNotFound after removing journal, got %v", err)
	}

	// 3. BeforeRename fault injection during OpRestoreContent -> StatePartial & VerifyRecoveredState failure.
	app, tok := approveRecoveryPlan(t, env, plan)
	renameErr := errors.New("injected rename fault")
	res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: plan.PlanID, Principal: "operator", SessionID: env.sessionID, PolicyDigest: "sha256:pol-rec",
		ApprovalID: app.RequestID, CapabilityToken: &tok, AuthService: env.authSvc, Now: env.now.Add(2e9),
		FaultHooks: &FaultHooks{
			BeforeRename: func(idx int, op PlannedOperation) error {
				return renameErr
			},
		},
	})
	if !errors.Is(err, renameErr) || res.State != StateOutcomeUnknown {
		t.Fatalf("expected StateOutcomeUnknown on op[0] BeforeRename fault, got state=%s err=%v", res.State, err)
	}

	// 4. OpRecreateFile + OpRemoveCreated + OpEnsureDir full ApplyPlan happy path and VerifyRecoveredState error branches.
	env2 := newRecoveryEnv(t)
	delMe := filepath.Join(env2.ws, "delme.txt")
	subDir := filepath.Join(env2.ws, "subdir")
	_ = os.WriteFile(delMe, []byte("restore-data"), 0o600)
	_ = os.MkdirAll(subDir, 0o750)
	snap2, err := env2.snaps.Create(snapshot.CreateInput{TargetRoot: env2.ws, Now: env2.now})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(delMe)
	_ = os.RemoveAll(subDir)
	_ = os.WriteFile(filepath.Join(env2.ws, "extra.txt"), []byte("unwanted"), 0o600)

	plan2, err := env2.rec.CreatePlan(CreatePlanInput{SnapshotID: snap2.SnapshotID, Now: env2.now})
	if err != nil {
		t.Fatal(err)
	}
	app2, tok2 := approveRecoveryPlan(t, env2, plan2)
	res2, err := env2.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: plan2.PlanID, Principal: "operator", SessionID: env2.sessionID, PolicyDigest: "sha256:pol-rec",
		ApprovalID: app2.RequestID, CapabilityToken: &tok2, AuthService: env2.authSvc, Now: env2.now.Add(2e9),
	})
	if err != nil || res2.State != StateVerified {
		t.Fatalf("expected verified recovery, got state=%s err=%v", res2.State, err)
	}

	// VerifyRecoveredState after post-recovery workspace tamper returns ErrVerificationFailed.
	_ = os.WriteFile(delMe, []byte("post-tamper"), 0o600)
	if _, err := env2.rec.VerifyRecoveredState(plan2.PlanID, snapshot.Limits{}); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed after post-recovery tamper, got %v", err)
	}

	// 5. executeSingleOp error branches: corrupted backup object digest mismatch, missing object, unknown op.
	env3 := newRecoveryEnv(t)
	badFile := filepath.Join(env3.ws, "missing_blob.txt")
	_ = os.WriteFile(badFile, []byte("orig"), 0o600)
	snap3, err := env3.snaps.Create(snapshot.CreateInput{TargetRoot: env3.ws, Now: env3.now})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(badFile)
	plan3, err := env3.rec.CreatePlan(CreatePlanInput{SnapshotID: snap3.SnapshotID, Now: env3.now})
	if err != nil {
		t.Fatal(err)
	}
	// Remove snapshot blob directories to exercise restoreAtomicInRoot / LoadObject failure.
	_ = os.RemoveAll(filepath.Join(env3.snaps.Dir(), "blobs"))
	_ = os.RemoveAll(filepath.Join(env3.snaps.Dir(), "objects"))
	root, err := os.OpenRoot(env3.ws)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if len(plan3.Operations) == 0 {
		t.Fatal("expected at least 1 op")
	}
	if err := env3.rec.executeSingleOp(root, env3.ws, 0, plan3.Operations[0], nil); err == nil {
		t.Fatalf("expected executeSingleOp failure when object missing for op %+v", plan3.Operations[0])
	}
	if err := env3.rec.executeSingleOp(root, env3.ws, 0, PlannedOperation{Operation: "UNKNOWN", RelPath: "x"}, nil); err == nil {
		t.Fatal("expected unknown operation error")
	}
	if err := env3.rec.executeSingleOp(root, env3.ws, 0, PlannedOperation{Operation: OpRestoreMode, RelPath: "missing.txt", TargetMode: 0o600}, nil); err == nil {
		t.Fatal("expected OpRestoreMode error on missing path")
	}

	// 6. Corrupt plan file triggers ErrPlanCorrupt on InspectPlan.
	_ = os.WriteFile(filepath.Join(env3.rec.dir, "plans", plan3.PlanID+".json"), []byte("{bad"), 0o600)
	if _, err := env3.rec.InspectPlan(plan3.PlanID); !errors.Is(err, ErrPlanCorrupt) {
		t.Fatalf("expected ErrPlanCorrupt, got %v", err)
	}
	// Tampered PlanDigest triggers ErrPlanCorrupt on InspectPlan (use valid plan2 ID).
	rawPlan, _ := json.Marshal(plan2)
	var m map[string]any
	_ = json.Unmarshal(rawPlan, &m)
	m["plan_digest"] = "sha256:" + strings.Repeat("0", 64)
	tamperedBytes, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(env3.rec.plansDir(), plan2.PlanID+".json"), tamperedBytes, 0o600)
	if _, err := env3.rec.InspectPlan(plan2.PlanID); !errors.Is(err, ErrPlanCorrupt) {
		t.Fatalf("expected ErrPlanCorrupt on digest mismatch, got %v", err)
	}
}
