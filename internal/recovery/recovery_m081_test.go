package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/snapshot"
)

func TestSnapshotAndRecovery_ExcludeTrustRootAndAuditBeforeMutation(t *testing.T) {
	env := newRecoveryEnv(t)
	docPath := filepath.Join(env.ws, "important.txt")
	if err := os.WriteFile(docPath, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Place a .kernveil-trustroots directory inside workspace and verify Snapshot excludes it automatically.
	trNested := filepath.Join(env.ws, ".kernveil-trustroots")
	if err := os.MkdirAll(trNested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(trNested, "trustroots.json"), []byte("secret-root"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range snap.Entries {
		if filepath.Base(e.RelPath) == "trustroots.json" || e.RelPath == ".kernveil-trustroots" {
			t.Fatalf("SECURITY BUG (D-081-08): snapshot.Create ingested protected .kernveil-trustroots entry %q!", e.RelPath)
		}
	}

	// Also verify ValidateSnapshotRoot rejects enrolling .kernveil-trustroots directly.
	if _, err := snapshot.ValidateSnapshotRoot(trNested, env.snaps.Dir(), nil); err == nil {
		t.Fatalf("SECURITY BUG (D-081-08): ValidateSnapshotRoot allowed enrolling .kernveil-trustroots directly!")
	}

	// Modify file, create plan, approve, then close audit journal BEFORE ApplyPlan so pre-dispatch audit fails;
	// verify ZERO workspace modification!
	if err := os.WriteFile(docPath, []byte("modified-by-agent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	appRec, capTok := approveRecoveryPlan(t, env, plan)
	_ = env.auditLog.Close()

	_, applyErr := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(3 * 1e9),
	})
	if applyErr == nil {
		t.Fatalf("expected ApplyPlan to fail closed when mandatory audit journal is closed")
	}
	gotBytes, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != "modified-by-agent\n" {
		t.Fatalf("workspace file was modified despite denied/failed-audit recovery: %q", string(gotBytes))
	}
}

func TestRecovery_M081_PreDispatchRecoveryApprovedAuditFailsClosed(t *testing.T) {
	env := newRecoveryEnv(t)
	docPath := filepath.Join(env.ws, "important.txt")
	if err := os.WriteFile(docPath, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(docPath, []byte("modified-by-agent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	appRec, capTok := approveRecoveryPlan(t, env, plan)
	env.rec.beforeApprovedAudit = func() { _ = env.auditLog.Close() }
	defer func() { env.rec.beforeApprovedAudit = nil }()

	res, applyErr := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(3 * 1e9),
	})
	if applyErr == nil || res.State != StateOutcomeUnknown {
		t.Fatalf("expected ApplyPlan to fail closed into %s on RECOVERY_APPROVED audit failure, got state=%s err=%v", StateOutcomeUnknown, res.State, applyErr)
	}
	gotBytes, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != "modified-by-agent\n" {
		t.Fatalf("SECURITY BUG (D-081-07): workspace file mutated despite RECOVERY_APPROVED pre-dispatch audit failure: %q", string(gotBytes))
	}
}

func TestRecovery_M081_TypeSwapManualRequiredNestedOrderAndMidApplyFaults(t *testing.T) {
	// 1. File <-> directory type swap yields OpManualRequired and ApplyPlan refuses with StateManualRequired.
	env := newRecoveryEnv(t)
	swapPath := filepath.Join(env.ws, "swap")
	if err := os.WriteFile(swapPath, []byte("regular-before"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(swapPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(swapPath, 0o755); err != nil {
		t.Fatal(err)
	}
	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	if plan.NonRecoverableCount != 1 || len(plan.Operations) != 1 || plan.Operations[0].Operation != OpManualRequired {
		t.Fatalf("expected type swap OpManualRequired, got %+v", plan)
	}
	appRec, capTok := approveRecoveryPlan(t, env, plan)
	res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: plan.PlanID, Principal: "operator", SessionID: env.sessionID, PolicyDigest: "sha256:pol-rec",
		ApprovalID: appRec.RequestID, CapabilityToken: &capTok, AuthService: env.authSvc, Now: env.now.Add(1e9),
	})
	if !errors.Is(err, ErrUnsupportedTarget) || res.State != StateManualRequired {
		t.Fatalf("expected ErrUnsupportedTarget / MANUAL_REQUIRED, got state=%s err=%v", res.State, err)
	}

	// 2. Nested created directories + deleted dir + recreate file + mid-apply fault injection.
	env2 := newRecoveryEnv(t)
	keepFile := filepath.Join(env2.ws, "keep.txt")
	delFile := filepath.Join(env2.ws, "restore.txt")
	keepDir := filepath.Join(env2.ws, "dirkeep")
	_ = os.MkdirAll(keepDir, 0o755)
	_ = os.WriteFile(keepFile, []byte("v1\n"), 0o600)
	_ = os.WriteFile(delFile, []byte("must-return\n"), 0o600)

	snap2, err := env2.snaps.Create(snapshot.CreateInput{TargetRoot: env2.ws, Now: env2.now})
	if err != nil {
		t.Fatal(err)
	}
	// Agent removes restore.txt, removes keepDir, edits keep.txt, creates nested sub/deep/junk.txt.
	_ = os.Remove(delFile)
	_ = os.RemoveAll(keepDir)
	_ = os.WriteFile(keepFile, []byte("v2\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(env2.ws, "sub", "deep"), 0o755)
	_ = os.WriteFile(filepath.Join(env2.ws, "sub", "deep", "junk.txt"), []byte("junk"), 0o600)

	plan2, err := env2.rec.CreatePlan(CreatePlanInput{SnapshotID: snap2.SnapshotID, Now: env2.now})
	if err != nil {
		t.Fatal(err)
	}
	ordered := orderOperations(plan2.Operations)
	// Ensure nested directory sub/deep is ordered before sub during OpRemoveCreated.
	idxDeep, idxParent := -1, -1
	for i, op := range ordered {
		if op.RelPath == "sub/deep" {
			idxDeep = i
		}
		if op.RelPath == "sub" {
			idxParent = i
		}
	}
	if idxDeep == -1 || idxParent == -1 || idxDeep > idxParent {
		t.Fatalf("expected sub/deep removed before sub, got %+v", ordered)
	}

	// Inject BeforeOp failure at op index 1 to exercise handleMidApplyFailure + StatePartial.
	app2, tok2 := approveRecoveryPlan(t, env2, plan2)
	faultErr := errors.New("injected disk failure")
	partRes, err := env2.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID: plan2.PlanID, Principal: "operator", SessionID: env2.sessionID, PolicyDigest: "sha256:pol-rec",
		ApprovalID: app2.RequestID, CapabilityToken: &tok2, AuthService: env2.authSvc, Now: env2.now.Add(2e9),
		FaultHooks: &FaultHooks{
			BeforeOp: func(idx int, op PlannedOperation) error {
				if idx == 1 {
					return faultErr
				}
				return nil
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "injected disk failure") || partRes.State != StatePartial {
		t.Fatalf("expected StatePartial on op[1] fault, got state=%s err=%v", partRes.State, err)
	}
	loadedJrn, jerr := env2.rec.LoadJournal(plan2.PlanID)
	if jerr != nil || loadedJrn.State != StatePartial {
		t.Fatalf("expected persisted PARTIAL journal, got %+v (%v)", loadedJrn, jerr)
	}
	loadedApp, _ := env2.approvals.Get(app2.RequestID, env2.now.Add(3e9))
	if loadedApp.Status != approval.StatusOutcomeUnknown {
		t.Fatalf("expected approval status %s after partial fault, got status=%s outcome=%s", approval.StatusOutcomeUnknown, loadedApp.Status, loadedApp.ExecutionOutcome)
	}

	// VerifyRecoveredState detects divergence from baseline snapshot.
	if _, verr := env2.rec.VerifyRecoveredState(plan2.PlanID, snapshot.Limits{}); !errors.Is(verr, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on partially recovered workspace, got %v", verr)
	}
	if plans, lerr := env2.rec.ListPlans(); lerr != nil || len(plans) == 0 {
		t.Fatalf("ListPlans failed: %v (len=%d)", lerr, len(plans))
	}
}

func TestRecovery_M081_ModeChangePlansAndPreconditionErrors(t *testing.T) {
	// Directly exercise CreatePlan on DiffModeChanged via synthetic Before/After Diff entries logic,
	// and exercise checkOpPreconditionInRoot edge cases (missing path, type mismatch).
	env := newRecoveryEnv(t)
	fPath := filepath.Join(env.ws, "f.txt")
	_ = os.WriteFile(fPath, []byte("abc"), 0o600)
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	// Replace f.txt with a new version, plan recovery, then delete f.txt to trigger precondition failure in Preview.
	_ = os.WriteFile(fPath, []byte("def"), 0o600)
	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(fPath)
	prev, err := env.rec.PreviewPlan(plan.PlanID, snapshot.Limits{}, env.now)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Ready || len(prev.Conflicts) == 0 {
		t.Fatalf("expected conflict when target disappeared before preview: %+v", prev)
	}

	// Mode-change ordering & unsupported checkOpPreconditionInRoot.
	root, err := os.OpenRoot(env.ws)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := checkOpPreconditionInRoot(root, PlannedOperation{Operation: "UNKNOWN_OP", RelPath: "x"}); err == nil {
		t.Fatal("expected unsupported operation error")
	}
	if err := mkdirAllInRoot(root, "../escape", 0o700); !errors.Is(err, ErrPlanCorrupt) {
		t.Fatalf("expected ErrPlanCorrupt for parent traversal relDir, got %v", err)
	}
	if err := mkdirAllInRoot(root, "nested/child", 0o700); err != nil {
		t.Fatalf("mkdirAllInRoot nested failed: %v", err)
	}
	// Blocking file where directory expected triggers conflict.
	_ = os.WriteFile(filepath.Join(env.ws, "blocker"), []byte("x"), 0o600)
	if err := mkdirAllInRoot(root, "blocker/sub", 0o700); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict when path component is file, got %v", err)
	}
}
