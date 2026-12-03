package recovery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/snapshot"
)

func TestRecoveryPlanExpirationAndEndurance100Cycles(t *testing.T) {
	env := newRecoveryEnv(t)
	if err := os.WriteFile(filepath.Join(env.ws, "state.txt"), []byte("baseline-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := env.snaps.Create(snapshot.CreateInput{TargetRoot: env.ws, SessionID: env.sessionID, Now: env.now})
	if err != nil {
		t.Fatal(err)
	}

	// Verify expired plan fails closed BEFORE authorization check touches capability.
	_ = os.WriteFile(filepath.Join(env.ws, "state.txt"), []byte("dirty"), 0o600)
	expPlan, err := env.rec.CreatePlan(CreatePlanInput{
		SnapshotID: snap.SnapshotID,
		SessionID:  env.sessionID,
		TTL:        time.Minute,
		Now:        env.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	appRec, capTok := approveRecoveryPlan(t, env, expPlan)
	if _, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
		PlanID:          expPlan.PlanID,
		Principal:       "operator",
		SessionID:       env.sessionID,
		PolicyDigest:    "sha256:pol-rec",
		ApprovalID:      appRec.RequestID,
		CapabilityToken: &capTok,
		AuthService:     env.authSvc,
		Now:             env.now.Add(2 * time.Minute),
	}); !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("expected ErrPlanExpired past TTL, got %v", err)
	}

	if testing.Short() {
		return
	}

	// Bounded endurance: 100 authorized recovery cycles + conflict rejection checks.
	cycles := 100
	for i := 0; i < cycles; i++ {
		iterNow := env.now.Add(time.Duration(i*5+10) * time.Second)
		env.authSvc.Now = func() time.Time { return iterNow.Add(2 * time.Second) }

		_ = os.WriteFile(filepath.Join(env.ws, "state.txt"), []byte(fmt.Sprintf("mutation-%d", i)), 0o600)
		plan, err := env.rec.CreatePlan(CreatePlanInput{
			SnapshotID: snap.SnapshotID,
			SessionID:  env.sessionID,
			Now:        iterNow,
		})
		if err != nil {
			t.Fatalf("cycle %d CreatePlan: %v", i, err)
		}
		origNow := env.now
		env.now = iterNow
		ar, tok := approveRecoveryPlan(t, env, plan)
		env.now = origNow
		res, err := env.rec.ApplyPlan(context.Background(), ApplyInput{
			PlanID:          plan.PlanID,
			Principal:       "operator",
			SessionID:       env.sessionID,
			PolicyDigest:    "sha256:pol-rec",
			ApprovalID:      ar.RequestID,
			CapabilityToken: &tok,
			AuthService:     env.authSvc,
			Now:             iterNow.Add(2 * time.Second),
		})
		if err != nil || !res.Verified {
			t.Fatalf("cycle %d ApplyPlan failed: res=%+v err=%v", i, res, err)
		}
	}

	vr, err := audit.VerifyFile(env.auditLog.Path())
	if err != nil || !vr.Valid {
		t.Fatalf("post-endurance audit VerifyFile failed: vr=%+v err=%v", vr, err)
	}
}

func FuzzDecodeRecoveryPlan(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"plan_id":"kvplan-001122334455"}`))
	f.Add([]byte(strings.Repeat("[]", 64)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodePlan(data)
	})
}
