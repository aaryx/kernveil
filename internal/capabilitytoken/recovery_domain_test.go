package capabilitytoken

import (
	"errors"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestDomainRecoveryIsolationAndBinding(t *testing.T) {
	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open keyring: %v", err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rec, err := kr.Init("local-authority", now)
	if err != nil {
		t.Fatalf("Init keyring: %v", err)
	}

	spec := ActionSpec{
		Domain:                  DomainRecovery,
		SessionID:               "kvs-1122334455667788",
		PolicyDigest:            "sha256:pol1",
		RecoveryPlanID:          "kvplan-112233445566",
		RecoveryPlanDigest:      "sha256:plan1122",
		TargetRoot:              "/workspace/repo",
		SnapshotID:              "kvsnap-112233445566",
		ExpectedPostStateDigest: "sha256:post1122",
	}
	tok, err := Issue(kr, IssueRequest{
		Issuer:       "local-authority",
		KeyID:        rec.KeyID,
		Subject:      "operator",
		Audience:     "recovery-engine",
		SessionID:    spec.SessionID,
		Domain:       DomainRecovery,
		PlanDigest:   spec.RecoveryPlanDigest,
		PolicyDigest: spec.PolicyDigest,
		Action:       spec,
		TTL:          5 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("Issue recovery token: %v", err)
	}

	if err := VerifyToken(tok, kr, VerifyExpectation{
		Audience:     "recovery-engine",
		SessionID:    spec.SessionID,
		Domain:       DomainRecovery,
		PolicyDigest: spec.PolicyDigest,
		PlanDigest:   spec.RecoveryPlanDigest,
		Action:       spec,
	}, now.Add(time.Minute)); err != nil {
		t.Fatalf("VerifyToken recovery failed: %v", err)
	}

	// Cross-domain replay against installer_apply must fail closed.
	if err := VerifyToken(tok, kr, VerifyExpectation{
		Audience:     "recovery-engine",
		SessionID:    spec.SessionID,
		Domain:       identity.DomainInstaller,
		PolicyDigest: spec.PolicyDigest,
		Action:       spec,
	}, now.Add(time.Minute)); !errors.Is(err, ErrDomainMismatch) {
		t.Fatalf("expected ErrDomainMismatch replaying recovery token in installer domain, got %v", err)
	}

	// Mutating ExpectedPostStateDigest or TargetRoot must fail ActionDigest verification.
	badSpec := spec
	badSpec.TargetRoot = "/workspace/other"
	if err := VerifyToken(tok, kr, VerifyExpectation{
		Audience:     "recovery-engine",
		SessionID:    spec.SessionID,
		Domain:       DomainRecovery,
		PolicyDigest: spec.PolicyDigest,
		PlanDigest:   spec.RecoveryPlanDigest,
		Action:       badSpec,
	}, now.Add(time.Minute)); !errors.Is(err, ErrActionMismatch) {
		t.Fatalf("expected ErrActionMismatch for mutated target root, got %v", err)
	}
}
