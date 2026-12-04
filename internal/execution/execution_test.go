package execution_test

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/execution"
)

func TestBuildEnv_FiltersSecretsAndLoaders(t *testing.T) {
	host := []string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"OPENAI_API_KEY=sk-secret",
		"GITHUB_TOKEN=ghp_secret",
		"LD_PRELOAD=/tmp/evil.so",
		"WSL_INTEROP=/run/WSL/1_interop",
		"NODE_OPTIONS=--require=/tmp/hook.js",
	}
	allow := []string{"PATH", "HOME", "LD_PRELOAD", "WSL_INTEROP"}

	got := execution.BuildEnv(allow, host)
	want := []string{"PATH=/usr/bin", "HOME=/home/user"}
	if !slices.Equal(got, want) {
		t.Fatalf("BuildEnv got %v, want %v", got, want)
	}
}

func TestStartAndShutdown_RealSubprocessHelper(t *testing.T) {
	if os.Getenv("KERNVEIL_EXEC_HELPER") == "1" {
		_, _ = os.Stderr.WriteString("helper-stderr-boot\n")
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := sc.Text()
			if line == "exit" {
				return
			}
			_, _ = os.Stdout.WriteString("echo:" + line + "\n")
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Test helper receives KERNVEIL_EXEC_HELPER only when explicitly allowlisted.
	env := append(os.Environ(), "KERNVEIL_EXEC_HELPER=1", "UNRELATED_SECRET=must-not-leak", "TEMP="+tmp, "TMP="+tmp)
	proc, err := execution.Start(ctx, execution.Spec{
		Command:       exe,
		Args:          []string{"-test.run=^TestStartAndShutdown_RealSubprocessHelper$"},
		WorkingDir:    tmp,
		AllowedEnv:    []string{"KERNVEIL_EXEC_HELPER", "SYSTEMROOT", "PATH", "TEMP", "TMP"},
		HostEnviron:   env,
		ShutdownGrace: 1500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	if _, err := proc.Stdin().Write([]byte("ping\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	r := bufio.NewReader(proc.Stdout())
	line, err := r.ReadString('\n')
	if err != nil || !strings.Contains(line, "echo:ping") {
		t.Fatalf("unexpected stdout: line=%q err=%v", line, err)
	}

	if _, err := proc.Stdin().Write([]byte("exit\n")); err != nil {
		t.Fatalf("write exit: %v", err)
	}
	if err := proc.Shutdown(); err != nil {
		t.Fatalf("Shutdown failed: %v (stderr=%q)", err, proc.RecentStderr())
	}
	if !strings.Contains(proc.RecentStderr(), "helper-stderr-boot") {
		t.Fatalf("expected stderr capture, got %q", proc.RecentStderr())
	}
	if _, err := os.Stat(filepath.Clean(tmp)); err != nil {
		t.Fatal(err)
	}
}

func TestExecution_NonZeroExitNotStolenByContextWatcher(t *testing.T) {
	if os.Getenv("KERNVEIL_EXEC_HELPER") == "exit7" {
		os.Exit(7)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	env := []string{"KERNVEIL_EXEC_HELPER=exit7", "TEMP=" + tmp, "TMP=" + tmp, "SYSTEMROOT=" + os.Getenv("SYSTEMROOT")}
	for i := 0; i < 15; i++ {
		proc, err := execution.Start(context.Background(), execution.Spec{
			Command:     exe,
			Args:        []string{"-test.run=^TestExecution_NonZeroExitNotStolenByContextWatcher$"},
			WorkingDir:  tmp,
			AllowedEnv:  []string{"KERNVEIL_EXEC_HELPER", "TEMP", "TMP", "SYSTEMROOT"},
			HostEnviron: env,
		})
		if err != nil {
			t.Fatalf("iter %d: Start failed: %v", i, err)
		}
		waitErr := <-proc.WaitDone()
		if waitErr == nil {
			t.Fatalf("iter %d: WaitDone() swallowed non-zero exit error (channel race!)", i)
		}
		if shutErr := proc.Shutdown(); shutErr == nil {
			t.Fatalf("iter %d: Shutdown() returned nil after non-zero exit", i)
		}
		if err2 := <-proc.WaitDone(); err2 == nil {
			t.Fatalf("iter %d: subsequent WaitDone() lost non-zero exit error after Shutdown()", i)
		}
	}
}
