package runtimeexec_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/runtimeexec"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestRuntimeExec_StreamingMethodsValidationAndFailClosed(t *testing.T) {
	// Unsupported mode validation.
	if err := (runtimeexec.Spec{Mode: "BOGUS", Command: "echo"}).Validate(); err == nil {
		t.Fatal("expected invalid mode error")
	}
	if err := (runtimeexec.Spec{Command: ""}).Validate(); err == nil {
		t.Fatal("expected missing command error")
	}
	if err := (runtimeexec.Spec{Mode: runtimeexec.ModeConfined, Command: "/bin/sh"}).Validate(); err == nil {
		t.Fatal("expected missing sandbox profile error")
	}

	prof := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "rx-cov",
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/work",
		ReadRoots:          []string{"/srv/work", "/usr"},
		ExecRoots:          []string{"/usr/bin"},
		AllowedExecutables: []string{"/usr/bin/env"},
		EnvAllowlist:       []string{"PATH"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		RequiredControls:   sandbox.MandatoryControls(),
	}
	// Missing AuditPath rejected for CONFINED.
	if err := (runtimeexec.Spec{Mode: runtimeexec.ModeConfined, Command: "/usr/bin/env", Profile: &prof}).Validate(); err == nil {
		t.Fatal("expected missing audit path error")
	}

	// Verify Unconfined streaming Process handles safely.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec := runtimeexec.Spec{
		Mode:        runtimeexec.ModeUnconfined,
		Command:     exe,
		Args:        []string{"-test.run=TestRuntimeExecHelperProcess"},
		AllowedEnv:  []string{"PATH", "SYSTEMROOT", "TEMP", "TMP"},
		HostEnviron: append(os.Environ(), "KERNVEIL_EXEC_HELPER=1"),
	}
	p, err := runtimeexec.Start(context.Background(), spec)
	if err != nil {
		t.Fatalf("Start unconfined: %v", err)
	}
	if p.Stdin() == nil || p.Stdout() == nil {
		t.Fatal("expected non-nil Stdin/Stdout")
	}
	_ = p.RecentStderr()
	_ = p.AuthDecision()
	_ = p.PreSnapshot()
	_ = p.SandboxResult()
	_, _ = p.Stdin().Write([]byte(""))
	_ = p.Shutdown()
	<-p.WaitDone()

	if runtime.GOOS != "linux" {
		dir := t.TempDir()
		j, err := audit.OpenJournal(filepath.Join(dir, "a.jsonl"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = j.Close() }()
		_, rerr := runtimeexec.Run(context.Background(), runtimeexec.Spec{
			Mode: runtimeexec.ModeConfined, Command: "/usr/bin/env",
			Profile: &prof, AuditPath: filepath.Join(dir, "a.jsonl"), AuditJournal: j,
		}, 4096)
		if rerr == nil {
			t.Fatal("expected non-Linux ModeConfined failure")
		}
	}
}
