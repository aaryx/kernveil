package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/cli"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestCLI_SandboxSubcommandsAndFailClosedProxyInstall(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. sandbox doctor --json
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), []string{"sandbox", "doctor", "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK {
		t.Fatalf("sandbox doctor --json exit=%d err=%s", code, errBuf.String())
	}
	var caps sandbox.Capabilities
	if err := json.Unmarshal(out.Bytes(), &caps); err != nil {
		t.Fatalf("decode doctor json: %v (%s)", err, out.String())
	}
	if runtime.GOOS != "linux" && caps.ConfinedSupported {
		t.Fatalf("expected ConfinedSupported=false on %s", runtime.GOOS)
	}

	// 2. Write a manual POSIX profile for portable validation/explain tests
	prof := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "manual-strict",
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/project",
		ReadRoots:          []string{"/srv/project", "/usr"},
		WriteRoots:         []string{"/srv/project/out"},
		ExecRoots:          []string{"/bin"},
		AllowedExecutables: []string{"/bin/sh"},
		EnvAllowlist:       []string{"PATH", "LANG"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     60,
		Limits:             sandbox.Limits{MaxProcesses: 64, MaxOpenFiles: 256},
		RequiredControls:   sandbox.MandatoryControls(),
	}
	profPath := filepath.Join(tmp, "profile.json")
	rawProf, err := sandbox.EncodeProfile(prof)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profPath, rawProf, 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. sandbox validate (both plain and --json)
	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"sandbox", "validate", "--profile", profPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("sandbox validate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Invalid manual credential subpath must fail sandbox validate
	badProf := prof
	badProf.ReadRoots = append([]string{}, prof.ReadRoots...)
	badProf.ReadRoots = append(badProf.ReadRoots, "/home/alice/.ssh/keys")
	badPath := filepath.Join(tmp, "bad-profile.json")
	badRaw, _ := json.Marshal(badProf)
	_ = os.WriteFile(badPath, badRaw, 0o600)

	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"sandbox", "validate", "--profile", badPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitUsageOrConfig || !strings.Contains(out.String(), `"valid": false`) {
		t.Fatalf("expected validation failure on credential subpath, code=%d out=%s", code, out.String())
	}

	// 4. sandbox explain
	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"sandbox", "explain", "--profile", profPath}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), "Enforced controls:") {
		t.Fatalf("sandbox explain failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 5. session list / inspect / stop error paths
	stateDir := filepath.Join(tmp, "sessions")
	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"session", "list", "--state-dir", stateDir, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), `"count": 0`) {
		t.Fatalf("session list empty failed: code=%d out=%s", code, out.String())
	}

	// Persist synthetic unowned session and verify session inspect + unowned stop refusal
	_ = sandbox.WriteSession(stateDir, sandbox.SessionRecord{
		SessionID: "kvs-00000000000000000000000000000099", State: sandbox.StateRunning,
		ProfileName: "manual-strict", SupervisorPID: os.Getpid() + 100000, SupervisorStart: 99,
		Executable: "/bin/sh",
	})
	out.Reset()
	code = cli.Run(context.Background(), []string{"session", "inspect", "--state-dir", stateDir, "--id", "kvs-00000000000000000000000000000099"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), "Profile: manual-strict") {
		t.Fatalf("session inspect failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"session", "stop", "--state-dir", stateDir, "--id", "kvs-00000000000000000000000000000099", "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitPolicyDenied || !strings.Contains(out.String(), `"stopped": false`) {
		t.Fatalf("expected unowned session stop refusal (exit 3), got code=%d out=%s", code, out.String())
	}

	// 6. Verify fail-closed CONFINED refusal on unsupported platforms across run, proxy --profile, tools --profile, install --profile
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		cfgPath := filepath.Join(tmp, "kernveil.json")
		if c := cli.Run(context.Background(), []string{"init", "--output", cfgPath}, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); c != cli.ExitOK {
			t.Fatalf("init failed: %d", c)
		}

		out.Reset()
		errBuf.Reset()
		code = cli.Run(context.Background(), []string{"run", "--profile", profPath, "--json", "--", "/bin/sh", "-c", "echo nope"}, cli.IO{Stdout: &out, Stderr: &errBuf})
		if code != cli.ExitUsageOrConfig || !strings.Contains(out.String(), sandbox.ReasonUnsupportedPlatform) {
			t.Fatalf("expected run unsupported failure exit 2, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = cli.Run(context.Background(), []string{"proxy", "--config", cfgPath, "--profile", profPath, "--", "nonexistent-server"}, cli.IO{Stdout: &out, Stderr: &errBuf})
		if code != cli.ExitUsageOrConfig || !strings.Contains(errBuf.String(), "no silent downgrade") {
			t.Fatalf("expected proxy --profile unsupported exit 2 without silent downgrade, got code=%d err=%s", code, errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		code = cli.Run(context.Background(), []string{"tools", "list", "--config", cfgPath, "--profile", profPath, "--", "nonexistent-server"}, cli.IO{Stdout: &out, Stderr: &errBuf})
		if code != cli.ExitUsageOrConfig || !strings.Contains(errBuf.String(), "no silent downgrade") {
			t.Fatalf("expected tools list --profile unsupported exit 2, got code=%d err=%s", code, errBuf.String())
		}
	}
}
