package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/snapshot"
)

type testEnv struct {
	ws        string
	snaps     *snapshot.Store
	rec       *Store
	kr        *keyring.Store
	sessions  *identity.SessionStore
	approvals *approval.Store
	auditLog  *audit.Journal
	authSvc   *authorization.Service
	sessionID string
	issuer    string
	keyID     string
	now       time.Time
}

func newRecoveryEnv(t *testing.T) *testEnv {
	t.Helper()
	base := t.TempDir()
	ws := filepath.Join(base, "workspace")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)

	snaps, err := snapshot.Open(filepath.Join(base, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := Open(filepath.Join(base, "recovery"), snaps)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := keyring.Open(filepath.Join(base, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	krec, err := kr.Init("local-authority", now)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(filepath.Join(base, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal:    "operator",
		Issuer:       "local-authority",
		Mode:         "enforce",
		Domain:       identity.DomainRecovery,
		PolicyDigest: "sha256:pol-rec",
	}, time.Hour, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	as, err := approval.Open(filepath.Join(base, "approvals"), 16)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(filepath.Join(base, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })

	authSvc := authorization.NewService(kr, ss, as, j)
	authSvc.RequireSession = true
	authSvc.Now = func() time.Time { return now.Add(2 * time.Second) }

	return &testEnv{
		ws:        ws,
		snaps:     snaps,
		rec:       rec,
		kr:        kr,
		sessions:  ss,
		approvals: as,
		auditLog:  j,
		authSvc:   authSvc,
		sessionID: sess.SessionID,
		issuer:    "local-authority",
		keyID:     krec.KeyID,
		now:       now,
	}
}

func approveRecoveryPlan(t *testing.T, env *testEnv, plan RecoveryPlan) (approval.ApprovalRequest, capabilitytoken.Token) {
	t.Helper()
	action := capabilitytoken.ActionSpec{
		Domain:                  identity.DomainRecovery,
		SessionID:               env.sessionID,
		PolicyDigest:            "sha256:pol-rec",
		RecoveryPlanID:          plan.PlanID,
		RecoveryPlanDigest:      plan.PlanDigest,
		TargetRoot:              plan.TargetRoot,
		SnapshotID:              plan.SnapshotID,
		ExpectedPostStateDigest: plan.ExpectedPostStateDigest,
	}
	req, err := env.approvals.CreateRequest(approval.CreateInput{
		Principal:      "operator",
		SessionID:      env.sessionID,
		Domain:         identity.DomainRecovery,
		TargetSummary:  plan.TargetRoot,
		PolicyVersion:  "v1",
		RequestedScope: identity.DomainRecovery + ":" + plan.PlanID,
		TTL:            15 * time.Minute,
		Action:         action,
	}, env.now)
	if err != nil {
		t.Fatal(err)
	}
	appRec, capTok, err := env.approvals.Approve(req.RequestID, env.issuer, env.keyID, "human-reviewer", "kernveil-recovery", "approved recovery", 10*time.Minute, env.kr, env.now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return appRec, capTok
}

func TestEndToEndRecoveryApprovalSingleUseAndVerification(t *testing.T) {
	env := newRecoveryEnv(t)

	// Baseline files.
	if err := os.WriteFile(filepath.Join(env.ws, "keep.txt"), []byte("keep-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.ws, "delete_restore.txt"), []byte("restore-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, SessionID: env.sessionID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate post-exec changes: modify keep.txt, delete delete_restore.txt, create extra.txt.
	_ = os.WriteFile(filepath.Join(env.ws, "keep.txt"), []byte("mutated-by-agent"), 0o600)
	_ = os.Remove(filepath.Join(env.ws, "delete_restore.txt"))
	_ = os.WriteFile(filepath.Join(env.ws, "extra.txt"), []byte("rogue-output"), 0o600)

	plan, err := env.rec.CreatePlan(CreatePlanInput{
		SnapshotID:   snap.SnapshotID,
		TargetRoot:   env.ws,
		SessionID:    env.sessionID,
		AuditJournal: env.auditLog,
		Now:          env.now,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if plan.RecoverableCount != 3 || len(plan.IrreversibleSideEffects) == 0 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// Apply without approval must fail closed.
	if _, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:       plan.PlanID,
		SessionID:    env.sessionID,
		PolicyDigest: "sha256:pol-rec",
		AuthService:  env.authSvc,
		Now:          env.now.Add(2 * time.Second),
	}); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("expected ErrApprovalRequired without approval, got %v", err)
	}

	appRec, capTok := approveRecoveryPlan(t, env, plan)
	res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyVersion:   "v1",
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(2 * time.Second),
	})
	if err != nil || !res.Verified || res.State != StateVerified {
		t.Fatalf("ApplyPlan failed: res=%+v err=%v", res, err)
	}

	gotKeep, _ := os.ReadFile(filepath.Join(env.ws, "keep.txt"))
	gotRestored, _ := os.ReadFile(filepath.Join(env.ws, "delete_restore.txt"))
	if string(gotKeep) != "keep-original" || string(gotRestored) != "restore-me" {
		t.Fatalf("restored bytes mismatch: keep=%q restored=%q", gotKeep, gotRestored)
	}
	if _, err := os.Stat(filepath.Join(env.ws, "extra.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created file extra.txt should be removed")
	}

	// Single-use replay of the same approval/token MUST fail closed even on a fresh plan or same plan.
	if _, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyVersion:   "v1",
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(3 * time.Second),
	}); err == nil {
		t.Fatalf("expected replay rejection on single-use recovery capability")
	}
}

func TestRecoveryDetectsExternalConflictAndRefusesOverwrite(t *testing.T) {
	env := newRecoveryEnv(t)
	_ = os.WriteFile(filepath.Join(env.ws, "user.txt"), []byte("baseline"), 0o600)
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(filepath.Join(env.ws, "user.txt"), []byte("agent-edit"), 0o600)
	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, SessionID: env.sessionID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	appRec, capTok := approveRecoveryPlan(t, env, plan)

	// External user edits an unrelated file outside plan operations AFTER plan creation -> ExpectedPostStateDigest conflict!
	_ = os.WriteFile(filepath.Join(env.ws, "user.txt"), []byte("agent-edit"), 0o600)
	_ = os.WriteFile(filepath.Join(env.ws, "unrelated-user-work.txt"), []byte("keep-me"), 0o600)
	if _, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(2 * time.Second),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on post-plan unrelated workspace edit, got %v", err)
	}
	_ = os.Remove(filepath.Join(env.ws, "unrelated-user-work.txt"))

	// External user edits user.txt AFTER plan creation and BEFORE apply.
	_ = os.WriteFile(filepath.Join(env.ws, "user.txt"), []byte("human-edit-preserved"), 0o600)

	prev, err := env.rec.PreviewPlan(plan.PlanID, snapshot.Limits{}, env.now.Add(time.Second))
	if err != nil || prev.Ready || len(prev.Conflicts) == 0 {
		t.Fatalf("expected PreviewPlan conflict, got prev=%+v err=%v", prev, err)
	}

	_, err = env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(2 * time.Second),
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict preserving user edit, got %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(env.ws, "user.txt"))
	if string(got) != "human-edit-preserved" {
		t.Fatalf("external user edit was overwritten! got %q", got)
	}
}

func TestRecoveryFaultInjectionPartialStateTrackedFailClosed(t *testing.T) {
	env := newRecoveryEnv(t)
	_ = os.WriteFile(filepath.Join(env.ws, "a.txt"), []byte("v1-a"), 0o600)
	_ = os.WriteFile(filepath.Join(env.ws, "b.txt"), []byte("v1-b"), 0o600)
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(env.ws, "a.txt"), []byte("v2-a"), 0o600)
	_ = os.WriteFile(filepath.Join(env.ws, "b.txt"), []byte("v2-b"), 0o600)

	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, SessionID: env.sessionID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	appRec, capTok := approveRecoveryPlan(t, env, plan)

	injected := errors.New("simulated crash before rename on op 1")
	res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		FaultHooks: &FaultHooks{
			BeforeRename: func(idx int, op PlannedOperation) error {
				if idx == 1 {
					return injected
				}
				return nil
			},
		},
		Now: env.now.Add(2 * time.Second),
	})
	if !errors.Is(err, injected) || res.State != StatePartial {
		t.Fatalf("expected StatePartial with injected error, got state=%s err=%v", res.State, err)
	}

	jrn, err := env.rec.LoadJournal(plan.PlanID)
	if err != nil || jrn.State != StatePartial || len(jrn.AppliedOps) != 1 {
		t.Fatalf("expected persisted partial recovery journal with 1 applied op, got %+v err=%v", jrn, err)
	}
}

func TestRecoveryEnsureDirModeRestoreAndListPlans(t *testing.T) {
	env := newRecoveryEnv(t)
	_ = os.MkdirAll(filepath.Join(env.ws, "subdir"), 0o700)
	_ = os.WriteFile(filepath.Join(env.ws, "subdir", "nested.txt"), []byte("nested-v1"), 0o600)
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, SessionID: env.sessionID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}

	// Delete entire directory tree + create extra directory.
	_ = os.RemoveAll(filepath.Join(env.ws, "subdir"))
	_ = os.MkdirAll(filepath.Join(env.ws, "extra-dir"), 0o700)
	_ = os.WriteFile(filepath.Join(env.ws, "extra-dir", "tmp.txt"), []byte("tmp"), 0o600)

	plan, err := env.rec.CreatePlan(CreatePlanInput{SnapshotID: snap.SnapshotID, SessionID: env.sessionID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}
	plans, err := env.rec.ListPlans()
	if err != nil || len(plans) != 1 {
		t.Fatalf("ListPlans unexpected: %+v err=%v", plans, err)
	}

	ar, tok := approveRecoveryPlan(t, env, plan)
	res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          plan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      ar.RequestID,
		CapabilityToken: &tok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(2 * time.Second),
	})
	if err != nil || !res.Verified {
		t.Fatalf("ApplyPlan nested dir recovery failed: res=%+v err=%v", res, err)
	}
	got, err := os.ReadFile(filepath.Join(env.ws, "subdir", "nested.txt"))
	if err != nil || string(got) != "nested-v1" {
		t.Fatalf("nested file mismatch: got=%q err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(env.ws, "extra-dir")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("extra-dir should have been removed cleanly")
	}
}
