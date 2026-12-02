//go:build linux && amd64

package runtimeexec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestModeConfined_EndToEndOnLinux(t *testing.T) {
	caps := sandbox.DetectCapabilities()
	if !caps.Supported() {
		t.Skipf("CONFINED mode unsupported on this Linux host: %s", strings.Join(caps.Missing, ", "))
	}

	shResolved, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skipf("/bin/sh unavailable: %v", err)
	}

	base := t.TempDir()
	_ = os.Chmod(base, 0o777)
	if parent := filepath.Dir(base); parent != base {
		_ = os.Chmod(parent, 0o777)
	}
	ws := filepath.Join(base, "ws")
	out := filepath.Join(ws, "out")
	_ = os.MkdirAll(out, 0o777)
	_ = os.Chmod(ws, 0o777)
	_ = os.Chmod(out, 0o777)
	if err := os.WriteFile(filepath.Join(base, "sentinel.txt"), []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	readRoots := []string{ws}
	for _, sysDir := range []string{"/bin", "/usr", "/lib", "/lib64"} {
		if info, serr := os.Stat(sysDir); serr == nil && info.IsDir() {
			readRoots = append(readRoots, sysDir)
		}
	}

	prof := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "rx-linux",
		Mode:               sandbox.ModeConfined,
		WorkDir:            ws,
		ReadRoots:          readRoots,
		WriteRoots:         []string{out},
		ReadFiles:          []string{"/dev/null", "/dev/urandom", "/dev/zero"},
		WriteFiles:         []string{"/dev/null"},
		ExecRoots:          []string{"/bin", "/usr/bin"},
		AllowedExecutables: []string{shResolved},
		EnvAllowlist:       []string{"PATH", "LANG"},
		EnvFixed:           map[string]string{"PATH": "/bin:/usr/bin", "HOME": ws},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		Limits:             sandbox.Limits{MaxProcesses: 64, MaxOpenFiles: 256, MaxFileSizeMB: 4},
		RequiredControls:   sandbox.MandatoryControls(),
	}

	auditPath := filepath.Join(base, "audit", "audit.jsonl")
	stateDir := filepath.Join(base, "state")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rr, err := Run(ctx, Spec{
		Mode:        ModeConfined,
		Command:     "/bin/sh",
		Args:        []string{"-c", "echo confined-ok && cat " + filepath.Join(base, "sentinel.txt") + " 2>&1 || true"},
		WorkingDir:  ws,
		HostEnviron: os.Environ(),
		Profile:     &prof,
		AuditPath:   auditPath,
		StateDir:    stateDir,
	}, 16384)
	if err != nil {
		t.Fatalf("runtimeexec confined Run failed: %v (stderr=%s)", err, rr.Stderr)
	}
	if !rr.Confined || rr.SandboxResult == nil || !rr.SandboxResult.Confined {
		t.Fatalf("expected confined=true result: %+v", rr)
	}
	if !strings.Contains(rr.Stdout, "confined-ok") {
		t.Fatalf("expected stdout marker, got %q", rr.Stdout)
	}
	if strings.Contains(rr.Stdout, "TOP-SECRET") {
		t.Fatalf("sentinel secret leaked through confined runtimeexec boundary: %q", rr.Stdout)
	}
	if vr, verr := audit.VerifyFile(auditPath); verr != nil || !vr.Valid || vr.RecordCount < 3 {
		t.Fatalf("audit chain invalid after confined run: vr=%+v err=%v", vr, verr)
	}
}
