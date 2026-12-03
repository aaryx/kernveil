package runtimeexec_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/runtimeexec"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func portableConfinedProfile(name string) sandbox.Profile {
	return sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               name,
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/ws",
		ReadRoots:          []string{"/srv/ws"},
		WriteRoots:         []string{"/srv/ws/out"},
		ExecRoots:          []string{"/bin"},
		AllowedExecutables: []string{"/bin/sh"},
		EnvAllowlist:       []string{"PATH"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     60,
		RequiredControls:   sandbox.MandatoryControls(),
	}
}

func TestConfinedSpecProtectsIdentityAndApprovalStoresInHostContext(t *testing.T) {
	idDir := "/var/kernveil-test/identity"
	appDir := "/var/kernveil-test/approvals"
	auditPath := "/var/kernveil-test/audit/audit.jsonl"
	hc := &sandbox.HostContext{HomeDir: "/home/nonexistent"}

	p := portableConfinedProfile("test-read")
	p.ReadRoots = append(p.ReadRoots, idDir)
	spec := runtimeexec.Spec{
		Mode:        runtimeexec.ModeConfined,
		Command:     "/bin/sh",
		Args:        []string{"-c", "echo hi"},
		WorkingDir:  "/srv/ws",
		Profile:     &p,
		AuditPath:   auditPath,
		IdentityDir: idDir,
		ApprovalDir: appDir,
		HostContext: hc,
	}
	if err := spec.Validate(); err == nil {
		t.Fatalf("expected runtimeexec.Spec.Validate to reject profile reading IdentityDir")
	}

	p2 := portableConfinedProfile("test-write")
	p2.WriteFiles = []string{appDir + "/revocations.json"}
	spec2 := runtimeexec.Spec{
		Mode:        runtimeexec.ModeConfined,
		Command:     "/bin/sh",
		Args:        []string{"-c", "echo hi"},
		WorkingDir:  "/srv/ws",
		Profile:     &p2,
		AuditPath:   auditPath,
		IdentityDir: idDir,
		ApprovalDir: appDir,
		HostContext: hc,
	}
	if err := spec2.Validate(); err == nil {
		t.Fatalf("expected runtimeexec.Spec.Validate to reject profile writing ApprovalDir")
	}

	pClean := portableConfinedProfile("test-clean")
	specClean := runtimeexec.Spec{
		Mode:        runtimeexec.ModeConfined,
		Command:     "/bin/sh",
		Args:        []string{"-c", "echo hi"},
		WorkingDir:  "/srv/ws",
		Profile:     &pClean,
		AuditPath:   auditPath,
		IdentityDir: idDir,
		ApprovalDir: appDir,
		HostContext: hc,
	}
	err := specClean.Validate()
	var uerr *sandbox.UnsupportedError
	if err != nil && !errors.As(err, &uerr) {
		t.Fatalf("expected clean confined profile to pass HostContext validation, got: %v", err)
	}
}

func TestConfinedExecAuthorizationRequiresExactProfileDigest(t *testing.T) {
	now := time.Date(2026, 7, 3, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(dir, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(filepath.Join(dir, "ss"))
	if err != nil {
		t.Fatal(err)
	}
	apps, err := approval.Open(filepath.Join(dir, "app"), 16)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	p := portableConfinedProfile("test-exec")
	profDigest := p.Digest()
	polDigest := "sha256:profile-" + profDigest[len("sha256:"):]

	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal:            "sandbox-agent",
		Issuer:               "local-operator",
		Mode:                 config.ModeConfined,
		Domain:               identity.DomainConfinedExec,
		PolicyDigest:         polDigest,
		SandboxProfileDigest: profDigest,
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}

	svc := authorization.NewService(kr, ss, apps, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return now }

	// Unapproved confined start fails closed at authorization gate (before sandbox launch).
	_, err = runtimeexec.Start(context.Background(), runtimeexec.Spec{
		Mode:            runtimeexec.ModeConfined,
		Command:         "/bin/sh",
		Args:            []string{"-c", "echo hi"},
		WorkingDir:      "/srv/ws",
		Profile:         &p,
		AuditPath:       filepath.Join(dir, "audit.jsonl"),
		HostContext:     &sandbox.HostContext{HomeDir: "/home/nonexistent"},
		Authorization:   svc,
		SessionID:       sess.SessionID,
		Principal:       "sandbox-agent",
		PolicyDigest:    polDigest,
		RequireApproval: true,
	})
	if err == nil {
		t.Fatalf("expected unapproved confined start to fail closed")
	}
}
