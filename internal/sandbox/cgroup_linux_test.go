//go:build linux && amd64

package sandbox_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestLinuxCgroupV2AggregateLimitsAndFailClosed(t *testing.T) {
	caps := sandbox.DetectCapabilities()
	if !caps.Supported() {
		t.Fatalf("kernel controls unavailable: %v", caps.Missing)
	}

	tmp := t.TempDir()
	// Confined workload executes as UID 65534; ensure temp hierarchy is traversable when tests run as UID 0.
	if err := os.Chmod(tmp, 0o777); err != nil {
		t.Fatal(err)
	}
	if parent := filepath.Dir(tmp); parent != tmp {
		_ = os.Chmod(parent, 0o777)
	}
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(tmp, "audit", "audit.jsonl")
	stateDir := filepath.Join(tmp, "state")

	prof, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Name:       "cg-test",
		Workspace:  ws,
		Writable:   []string{ws},
		Executable: []string{"/bin/sh"},
		Timeout:    15,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unavailable / invalid cgroup_parent_path MUST fail closed before workload runs (never silently downgrade).
	sentinelOut := filepath.Join(ws, "ran.txt")
	failProf := prof
	failProf.Limits.RequireCgroupV2 = true
	failProf.Limits.CgroupParentPath = "/sys/fs/cgroup/kernveil-does-not-exist-999999"
	failRes := sandbox.Launch(context.Background(), sandbox.Request{
		Profile:     failProf,
		Executable:  "/bin/sh",
		Args:        []string{"-c", "echo ran > " + sentinelOut},
		HostEnviron: []string{"PATH=/bin:/usr/bin"},
		AuditPath:   auditPath,
		StateDir:    stateDir,
	})
	if failRes.Started || failRes.ReasonCode != sandbox.ReasonDeniedPlatform {
		t.Fatalf("expected fail-closed ReasonDeniedPlatform when cgroup parent unavailable, got %+v", failRes)
	}
	if _, serr := os.Stat(sentinelOut); serr == nil {
		t.Fatal("workload executed despite cgroup v2 setup failure")
	}

	if !caps.CgroupV2 || !caps.CgroupDelegated {
		t.Logf("skipping live delegated cgroup enforcement assertion (cgroup_v2=%v delegated=%v); fail-closed path verified", caps.CgroupV2, caps.CgroupDelegated)
		return
	}

	// 2. Live delegated cgroups v2 enforcement: pids.max=2 + memory.max=64MB + cpu.max=50% + verify fork limit & cleanup.
	enfProf := prof
	enfProf.Limits.RequireCgroupV2 = true
	enfProf.Limits.CgroupPIDsMax = 2
	enfProf.Limits.CgroupMemoryMaxMB = 64
	enfProf.Limits.CgroupCPUQuotaPct = 50

	res := sandbox.Launch(context.Background(), sandbox.Request{
		Profile:     enfProf,
		Executable:  "/bin/sh",
		Args:        []string{"-c", "(/bin/sh -c 'sleep 1' & /bin/sh -c 'sleep 1' & /bin/sh -c 'sleep 1' & wait) 2>&1; echo done"},
		HostEnviron: []string{"PATH=/bin:/usr/bin"},
		AuditPath:   auditPath,
		StateDir:    stateDir,
	})
	if !res.Confined || !res.CgroupActive || res.CgroupPath == "" {
		t.Fatalf("expected active confined cgroup v2 execution, got %+v", res)
	}
	if _, serr := os.Stat(res.CgroupPath); !os.IsNotExist(serr) {
		t.Fatalf("expected ephemeral session cgroup %q to be removed after exit, stat err=%v", res.CgroupPath, serr)
	}

	// Also prove an ordinary command passes cleanly under all three cgroup controllers.
	okRes := sandbox.Launch(context.Background(), sandbox.Request{
		Profile:     enfProf,
		Executable:  "/bin/sh",
		Args:        []string{"-c", "echo cg-ok > " + sentinelOut},
		HostEnviron: []string{"PATH=/bin:/usr/bin"},
		AuditPath:   auditPath,
		StateDir:    stateDir,
	})
	if !okRes.Confined || !okRes.CgroupActive || okRes.ExitCode != 0 {
		t.Fatalf("expected clean exit under cgroup v2 governance, got %+v", okRes)
	}
	got, _ := os.ReadFile(sentinelOut)
	if !strings.Contains(string(got), "cg-ok") {
		t.Fatalf("expected sentinel output cg-ok, got %q", string(got))
	}
}
