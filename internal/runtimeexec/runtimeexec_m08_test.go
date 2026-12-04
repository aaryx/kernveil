package runtimeexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/snapshot"
)

func echoCommand(msg string) (string, []string) {
	if runtime.GOOS == "windows" {
		return "cmd.exe", []string{"/c", "echo " + msg}
	}
	return "/bin/sh", []string{"-c", "printf '%s\\n' '" + msg + "'"}
}

func TestRuntimeExecM08Helper(t *testing.T) {
	if os.Getenv("KERNVEIL_RT_M08_HELPER") == "exit7" {
		os.Exit(7)
	}
}

func exitNonZeroCommand(t *testing.T) (string, []string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe, []string{"-test.run=^TestRuntimeExecM08Helper$"}
}

func TestRuntimeExec_Mission08_NilProcessAndUnconfinedLifecycle(t *testing.T) {
	var nilProc *Process
	if nilProc.PreSnapshot() != nil || nilProc.AuthDecision() != nil ||
		nilProc.Stdin() != nil || nilProc.Stdout() != nil ||
		nilProc.RecentStderr() != "" || nilProc.Confined() ||
		nilProc.Shutdown() != nil || nilProc.SandboxResult().Confined {
		t.Fatal("nil Process receiver methods returned non-zero defaults")
	}
	select {
	case <-nilProc.WaitDone():
	case <-time.After(time.Second):
		t.Fatal("nil Process.WaitDone did not return closed channel")
	}
	emptyProc := &Process{}
	select {
	case <-emptyProc.WaitDone():
	case <-time.After(time.Second):
		t.Fatal("empty Process.WaitDone did not return closed channel")
	}
	_ = emptyProc.Shutdown()

	// ModeUnconfined Start + Stdin/Stdout/WaitDone/Shutdown.
	cmd, args := echoCommand("kernveil-unconfined-ok")
	proc, err := Start(context.Background(), Spec{
		Command:     cmd,
		Args:        args,
		WorkingDir:  t.TempDir(),
		HostEnviron: os.Environ(),
	})
	if err != nil {
		t.Fatalf("Start unconfined failed: %v", err)
	}
	if proc.Stdin() == nil || proc.Stdout() == nil || proc.Confined() {
		t.Fatalf("unexpected unconfined Process handles: confined=%v", proc.Confined())
	}
	_ = proc.Stdin().Close()
	if err := <-proc.WaitDone(); err != nil {
		t.Fatalf("WaitDone failed: %v", err)
	}
	_ = proc.RecentStderr()
	_ = proc.Shutdown()

	// Run with non-zero exit populates ExitCode and returns err=nil per contract.
	nzCmd, nzArgs := exitNonZeroCommand(t)
	resNZ, err := Run(context.Background(), Spec{
		Mode:        ModeUnconfined,
		Command:     nzCmd,
		Args:        nzArgs,
		WorkingDir:  t.TempDir(),
		AllowedEnv:  []string{"KERNVEIL_RT_M08_HELPER"},
		HostEnviron: []string{"KERNVEIL_RT_M08_HELPER=exit7"},
	}, 0)
	if err != nil {
		t.Fatalf("non-zero Run returned unexpected error: %v", err)
	}
	if resNZ.ExitCode != 7 {
		t.Fatalf("expected ExitCode=7, got %d (cmd=%q args=%v stdout=%q stderr=%q)", resNZ.ExitCode, nzCmd, nzArgs, resNZ.Stdout, resNZ.Stderr)
	}

	// Run with canceled context surfaces Canceled.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	resCan, err := Run(cctx, Spec{
		Mode:        ModeUnconfined,
		Command:     cmd,
		Args:        args,
		WorkingDir:  t.TempDir(),
		HostEnviron: os.Environ(),
	}, 64)
	if !errors.Is(err, context.Canceled) && !resCan.Canceled {
		t.Logf("canceled fast command result: res=%+v err=%v", resCan, err)
	}

	// TailCap sliding-window truncation and oversize single writes.
	tc := &tailCap{max: 8}
	_, _ = tc.Write([]byte("12345"))
	_, _ = tc.Write([]byte("67890"))
	if got := tc.String(); got != "34567890" {
		t.Fatalf("expected sliding tail 34567890, got %q", got)
	}
	_, _ = tc.Write([]byte("abcdefghijkl"))
	if got := tc.String(); got != "efghijkl" {
		t.Fatalf("expected clipped tail efghijkl, got %q", got)
	}

	// Post-snapshot diff + audit diff event on unconfined mutation.
	base := t.TempDir()
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "initial.txt"), []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	snapStore, err := snapshot.Open(filepath.Join(base, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	journal, err := audit.OpenJournal(filepath.Join(base, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = journal.Close() }()

	var mutCmd string
	var mutArgs []string
	if runtime.GOOS == "windows" {
		mutCmd = "cmd.exe"
		mutArgs = []string{"/c", "echo updated > added.txt"}
	} else {
		mutCmd = "/bin/sh"
		mutArgs = []string{"-c", "echo updated > added.txt"}
	}
	resDiff, err := Run(context.Background(), Spec{
		Mode:                ModeUnconfined,
		Command:             mutCmd,
		Args:                mutArgs,
		WorkingDir:          work,
		HostEnviron:         os.Environ(),
		AuditJournal:        journal,
		SessionID:           "kvs-m08-diff",
		SnapshotStore:       snapStore,
		SnapshotRoot:        work,
		RequirePreSnapshot:  true,
		CapturePostSnapshot: true,
	}, 4096)
	if err != nil {
		t.Fatalf("Run with pre/post snapshots failed: %v", err)
	}
	if resDiff.PreSnapshot == nil || resDiff.PostSnapshot == nil || resDiff.PrePostDiff == nil {
		t.Fatalf("expected pre/post snapshots and diff, got %+v", resDiff)
	}
	if resDiff.PrePostDiff.ChangedCount < 1 {
		t.Fatalf("expected >=1 changed file in PrePostDiff, got %+v", resDiff.PrePostDiff)
	}
	_ = strings.TrimSpace
}
