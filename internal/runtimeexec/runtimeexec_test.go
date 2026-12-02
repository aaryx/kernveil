package runtimeexec

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestRuntimeExecHelperProcess(t *testing.T) {
	if os.Getenv("KERNVEIL_RUNTIMEEXEC_HELPER") != "1" {
		return
	}
	mode := os.Getenv("KERNVEIL_RUNTIMEEXEC_HELPER_MODE")
	switch mode {
	case "echo":
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			fmt.Println("echo:" + sc.Text())
			_, _ = fmt.Fprintln(os.Stderr, "diag:"+sc.Text())
		}
	case "sleep":
		time.Sleep(10 * time.Second)
	default:
		fmt.Print("ok-out")
		_, _ = fmt.Fprint(os.Stderr, "ok-err")
	}
	os.Exit(0)
}

func TestSpecValidateAndUnconfinedExecution(t *testing.T) {
	if err := (Spec{}).Validate(); err == nil {
		t.Fatal("expected error for empty command")
	}
	if err := (Spec{Mode: Mode("MAGIC"), Command: "x"}).Validate(); err == nil {
		t.Fatal("expected error for unknown mode")
	}
	if err := (Spec{Mode: ModeConfined, Command: "x"}).Validate(); err == nil {
		t.Fatal("expected error for missing profile in CONFINED mode")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Interactive streaming unconfined run + stderr tail + Shutdown.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	proc, err := Start(ctx, Spec{
		Mode:        ModeUnconfined,
		Command:     exe,
		Args:        []string{"-test.run=^TestRuntimeExecHelperProcess$"},
		AllowedEnv:  []string{"KERNVEIL_RUNTIMEEXEC_HELPER", "KERNVEIL_RUNTIMEEXEC_HELPER_MODE"},
		HostEnviron: []string{"KERNVEIL_RUNTIMEEXEC_HELPER=1", "KERNVEIL_RUNTIMEEXEC_HELPER_MODE=echo"},
	})
	if err != nil {
		t.Fatalf("unconfined start failed: %v", err)
	}
	if proc.Confined() {
		t.Fatal("ModeUnconfined must never report Confined()==true")
	}
	_, _ = io.WriteString(proc.Stdin(), "ping\n")
	r := bufio.NewReader(proc.Stdout())
	line, err := r.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "echo:ping" {
		t.Fatalf("unexpected stdout line=%q err=%v", line, err)
	}
	if err := proc.Shutdown(); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if !strings.Contains(proc.RecentStderr(), "diag:ping") {
		t.Fatalf("expected stderr capture, got %q", proc.RecentStderr())
	}

	// One-shot Run.
	rr, err := Run(ctx, Spec{
		Mode:        ModeUnconfined,
		Command:     exe,
		Args:        []string{"-test.run=^TestRuntimeExecHelperProcess$"},
		AllowedEnv:  []string{"KERNVEIL_RUNTIMEEXEC_HELPER"},
		HostEnviron: []string{"KERNVEIL_RUNTIMEEXEC_HELPER=1"},
	}, 4096)
	if err != nil || rr.ExitCode != 0 || rr.Confined {
		t.Fatalf("unexpected Run result: rr=%+v err=%v", rr, err)
	}
	if rr.Stdout != "ok-out" || !strings.Contains(rr.Stderr, "ok-err") {
		t.Fatalf("unexpected stdio capture: %+v", rr)
	}

	// Timeout enforcement on Run.
	tctx, tcancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer tcancel()
	tr, terr := Run(tctx, Spec{
		Mode:          ModeUnconfined,
		Command:       exe,
		Args:          []string{"-test.run=^TestRuntimeExecHelperProcess$"},
		AllowedEnv:    []string{"KERNVEIL_RUNTIMEEXEC_HELPER", "KERNVEIL_RUNTIMEEXEC_HELPER_MODE"},
		HostEnviron:   []string{"KERNVEIL_RUNTIMEEXEC_HELPER=1", "KERNVEIL_RUNTIMEEXEC_HELPER_MODE=sleep"},
		ShutdownGrace: 50 * time.Millisecond,
	}, 4096)
	if !errors.Is(terr, context.DeadlineExceeded) || !tr.TimedOut {
		t.Fatalf("expected timeout error, got rr=%+v err=%v", tr, terr)
	}
}

func TestModeConfinedNeverDowngradesOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		t.Skip("linux/amd64 runs native confinement test")
	}
	p := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "test-strict",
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
	tmp := t.TempDir()
	proc, err := Start(context.Background(), Spec{
		Mode:        ModeConfined,
		Command:     "/bin/sh",
		Profile:     &p,
		AuditPath:   filepath.Join(tmp, "audit.jsonl"),
		StateDir:    filepath.Join(tmp, "state"),
		HostContext: &sandbox.HostContext{HomeDir: "/home/nonexistent"},
	})
	if err == nil || proc != nil {
		t.Fatalf("expected fail-closed refusal off linux/amd64, got proc=%v err=%v", proc, err)
	}
	var uerr *sandbox.UnsupportedError
	if !errors.As(err, &uerr) {
		t.Fatalf("expected sandbox.UnsupportedError, got %T: %v", err, err)
	}
}
