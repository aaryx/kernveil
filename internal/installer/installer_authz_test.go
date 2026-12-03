package installer_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/policy"
)

func TestInstaller_RequireApprovalSingleUseAndTechnicalGatesNeverBypassed(t *testing.T) {
	now := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	exec := &fakeExecutor{res: installer.Result{ExitCode: 0}}
	m, j, _ := f.mediator(t, exec)
	defer j.Close()

	authDir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(authDir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(filepath.Join(authDir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal:    "installer-agent",
		Issuer:       "local-operator",
		Mode:         config.ModeGateway,
		Domain:       identity.DomainInstaller,
		PolicyDigest: f.engine.PolicyDigest(),
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	appStore, err := approval.Open(filepath.Join(authDir, "approvals"), 16)
	if err != nil {
		t.Fatal(err)
	}

	clock := now
	svc := authorization.NewService(kr, ss, appStore, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return clock }

	m.SessionID = sess.SessionID
	m.Principal = "installer-agent"
	m.Authorization = svc
	m.RequireApproval = true
	m.Now = func() time.Time { return clock }

	// 1. Missing approval fails closed with APPROVAL_REQUIRED + request id.
	out1, err := m.Apply(context.Background(), installer.Request{
		PlanDigest: f.plan.PlanDigest,
		Confirm:    true,
	})
	if err != nil || out1.Authorized || out1.Dispatched || out1.ReasonCode != policy.ReasonApprovalRequired || out1.ApprovalID == "" {
		t.Fatalf("expected fail-closed APPROVAL_REQUIRED, got %+v err=%v", out1, err)
	}
	if exec.calls != 0 {
		t.Fatalf("expected 0 executor calls before approval")
	}

	// 2. Approve single-use installer grant.
	clock = now.Add(time.Second)
	_, tok, err := appStore.Approve(out1.ApprovalID, "local-operator", "", "human-sec", "kernveil-installer", "ok install", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Tamper lockfile input BEFORE claiming approval: technical gate must reject WITHOUT consuming or bypassing!
	tamperPath := filepath.Join(f.dir, "package-lock.json")
	if err := os.WriteFile(tamperPath, []byte(`{"lockfileVersion":999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	clock = now.Add(2 * time.Second)
	outTamper, _ := m.Apply(context.Background(), installer.Request{
		PlanDigest:      f.plan.PlanDigest,
		Confirm:         true,
		ApprovalID:      out1.ApprovalID,
		CapabilityToken: &tok,
	})
	if outTamper.Authorized || outTamper.ReasonCode != installer.CodeInputChanged || exec.calls != 0 {
		t.Fatalf("human approval must NEVER bypass tampered input: got %+v calls=%d", outTamper, exec.calls)
	}

	// Restore exact verified lockfile input -> claim executes cleanly once.
	if err := os.WriteFile(tamperPath, []byte(`{"lockfileVersion":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	clock = now.Add(3 * time.Second)
	outOK, err := m.Apply(context.Background(), installer.Request{
		PlanDigest:      f.plan.PlanDigest,
		Confirm:         true,
		ApprovalID:      out1.ApprovalID,
		CapabilityToken: &tok,
	})
	if err != nil || !outOK.Authorized || !outOK.Installed || exec.calls != 1 {
		t.Fatalf("expected approved install to succeed once, got %+v err=%v calls=%d", outOK, err, exec.calls)
	}

	// 4. Replay of single-use grant rejected cleanly.
	clock = now.Add(4 * time.Second)
	outReplay, _ := m.Apply(context.Background(), installer.Request{
		PlanDigest:      f.plan.PlanDigest,
		Confirm:         true,
		ApprovalID:      out1.ApprovalID,
		CapabilityToken: &tok,
	})
	if outReplay.Authorized || outReplay.Dispatched || outReplay.ReasonCode != policy.ReasonApprovalAlreadyConsumed || exec.calls != 1 {
		t.Fatalf("expected replay denied with APPROVAL_ALREADY_CONSUMED, got %+v calls=%d", outReplay, exec.calls)
	}
}
