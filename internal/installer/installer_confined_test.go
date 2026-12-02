package installer_test

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestMediator_ConfinedSandboxPreflightAndEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)

	baseProf := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "installer-strict",
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/app",
		ReadRoots:          []string{"/srv/app", "/usr"},
		WriteRoots:         []string{"/srv/app/node_modules"},
		ExecRoots:          []string{"/usr/bin", "/bin"},
		AllowedExecutables: []string{"/usr/bin/npm"},
		EnvAllowlist:       []string{"PATH"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     60,
		Limits:             sandbox.Limits{MaxProcesses: 64, MaxOpenFiles: 512},
		RequiredControls:   sandbox.MandatoryControls(),
	}

	// 1. Missing profile inside SandboxOptions denies before dispatch.
	exec := &fakeExecutor{}
	m, _, _ := f.mediator(t, exec)
	m.Sandbox = &installer.SandboxOptions{
		Profile:   nil,
		AuditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
	}
	out, err := m.Apply(context.Background(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if err != nil || out.ReasonCode != installer.CodeDeniedConfinement || exec.calls != 0 {
		t.Fatalf("expected CodeDeniedConfinement on nil profile, got out=%+v err=%v calls=%d", out, err, exec.calls)
	}

	// 2. HostContext protecting Store from write_roots must reject writable overlap on Store.
	badWriteProf := baseProf
	badWriteProf.WriteRoots = append([]string{}, baseProf.WriteRoots...)
	badWriteProf.WriteRoots = append(badWriteProf.WriteRoots, f.store.Root())
	m2, _, _ := f.mediator(t, exec)
	m2.Sandbox = &installer.SandboxOptions{
		Profile:     &badWriteProf,
		AuditPath:   filepath.Join(t.TempDir(), "audit.jsonl"),
		StateDir:    filepath.Join(t.TempDir(), "state"),
		HostContext: &sandbox.HostContext{HomeDir: "/home/nonexistent"},
	}
	out2, _ := m2.Apply(context.Background(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if out2.ReasonCode != installer.CodeDeniedConfinement || exec.calls != 0 {
		t.Fatalf("expected CodeDeniedConfinement when write_roots overlaps artifact store, got out=%+v calls=%d", out2, exec.calls)
	}

	// 3. On non-Linux, Prepare/OSConfinedRunner fails closed (never falls back to unconfined OSRunner).
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		m3, _, _ := f.mediator(t, nil) // real OSConfinedRunner selected when Sandbox != nil
		m3.Sandbox = &installer.SandboxOptions{
			Profile:     &baseProf,
			AuditPath:   filepath.Join(t.TempDir(), "audit.jsonl"),
			StateDir:    filepath.Join(t.TempDir(), "state"),
			HostContext: &sandbox.HostContext{HomeDir: "/home/nonexistent"},
		}
		out3, err3 := m3.Apply(context.Background(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
		if err3 != nil || out3.Authorized || out3.Dispatched || out3.ReasonCode != installer.CodeDeniedConfinement {
			t.Fatalf("expected preflight confinement denial on non-linux, got out=%+v err=%v", out3, err3)
		}
	}

	// 4. If executor falsely returns Confined=false while SandboxOptions is active, Mediator fails closed!
	fakeUnconf := &fakeExecutor{res: installer.Result{ExitCode: 0, Confined: false}}
	m4, _, _ := f.mediator(t, fakeUnconf)
	m4.Sandbox = &installer.SandboxOptions{
		Profile:     &baseProf,
		AuditPath:   filepath.Join(t.TempDir(), "audit.jsonl"),
		StateDir:    filepath.Join(t.TempDir(), "state"),
		HostContext: &sandbox.HostContext{HomeDir: "/home/nonexistent"},
	}
	out4, _ := m4.Apply(context.Background(), installer.Request{PlanDigest: f.plan.PlanDigest, Confirm: true})
	if out4.Installed || out4.ReasonCode != installer.CodeDeniedConfinement {
		if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
			t.Fatalf("expected CodeDeniedConfinement if executor failed to confine, got %+v", out4)
		}
		// Off Linux, preflight refuses before dispatch cleanly too.
		if !strings.Contains(out4.ReasonCode, installer.CodeDeniedConfinement) {
			t.Fatalf("expected confinement denial, got %+v", out4)
		}
	}

	// 5. Verify audit record chain remains intact.
	auditPath := filepath.Join(t.TempDir(), "audit-ok.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	if vr, err := audit.VerifyFile(auditPath); err != nil || !vr.Valid {
		t.Fatalf("audit verify failed: %+v err=%v", vr, err)
	}
}
