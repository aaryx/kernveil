package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/sandbox"
)

func runCLIWithIO(args []string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), args, IO{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errBuf,
	})
	return code, out.String(), errBuf.String()
}

func TestCLI_M081_ProxySandboxInitRunAndInstallErrors(t *testing.T) {
	tmp := t.TempDir()

	// 1. sandbox init usage, existing without --force, success with warning (0 executables) on POSIX, or validation error on Windows.
	if code, _, _ := runCLIWithIO([]string{"sandbox", "init"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty sandbox init, got %d", code)
	}
	profPath := filepath.Join(tmp, "prof.json")
	if runtime.GOOS != "windows" {
		if code, out, _ := runCLIWithIO([]string{"sandbox", "init", "--workspace", tmp, "--executable", "/bin/sh", "--output", profPath}); code != ExitOK || !strings.Contains(out, "Created strict profile") {
			t.Fatalf("sandbox init failed: code=%d out=%q", code, out)
		}
		if code, _, _ := runCLIWithIO([]string{"sandbox", "init", "--workspace", tmp, "--executable", "/bin/sh", "--output", profPath}); code != ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig on existing profile without --force, got %d", code)
		}
		if code, _, _ := runCLIWithIO([]string{"sandbox", "init", "--workspace", tmp, "--executable", "/bin/sh", "--force", "--output", tmp}); code != ExitRuntimeError {
			t.Fatalf("expected ExitRuntimeError writing output to dir, got %d", code)
		}
	} else {
		// Write a valid POSIX sandbox profile directly for cross-platform CLI run/proxy flag error tests.
		if code, _, _ := runCLIWithIO([]string{"sandbox", "init", "--workspace", tmp, "--output", profPath}); code != ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig on Windows host path profile, got %d", code)
		}
		p := sandbox.Profile{
			SchemaVersion:      1,
			Name:               "test-prof",
			Mode:               config.ModeConfined,
			WorkDir:            "/workspace",
			Network:            sandbox.NetworkDisabled,
			RequiredControls:   sandbox.MandatoryControls(),
			TimeoutSeconds:     60,
			ReadRoots:          []string{"/workspace"},
			WriteRoots:         []string{"/workspace"},
			ExecRoots:          []string{"/usr/bin"},
			AllowedExecutables: []string{"/usr/bin/echo"},
		}
		enc, err := sandbox.EncodeProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(profPath, enc, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Invalid timeout -> ExitUsageOrConfig.
	if code, _, _ := runCLIWithIO([]string{"sandbox", "init", "--workspace", tmp, "--timeout", "-1", "--force", "--output", profPath}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on invalid timeout, got %d", code)
	}

	// 2. kernveil run negative usage/config/timeout paths + json unsupported output on non-Linux.
	if code, _, _ := runCLIWithIO([]string{"run", "--bad-flag"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad run flag, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"run", "--profile", profPath}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on missing command, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"run", "--profile", filepath.Join(tmp, "missing.json"), "--", "echo"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on missing profile, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"run", "--profile", profPath, "--timeout", "9999999", "--", "/bin/sh"}); code != ExitUsageOrConfig && code != ExitPolicyDenied {
		t.Fatalf("expected ExitUsageOrConfig or ExitPolicyDenied on invalid --timeout override, got %d", code)
	}
	if sandbox.CheckSupported() != nil {
		if code, _, _ := runCLIWithIO([]string{"run", "--profile", profPath, "--json", "--", "echo"}); code != ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig on non-Linux run, got code=%d", code)
		}
	}

	// 3. kernveil proxy error paths: usage, bad config JSON, policy compile error, missing upstream binary.
	if code, _, _ := runCLIWithIO([]string{"proxy", "--bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad proxy flag, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"proxy", "--config", filepath.Join(tmp, "missing.json"), "--", "echo"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on missing config, got %d", code)
	}
	badCfg := filepath.Join(tmp, "bad.json")
	_ = os.WriteFile(badCfg, []byte("{bad"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"proxy", "--config", badCfg, "--", "echo"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on malformed config JSON, got %d", code)
	}
	// Valid schema-clean config with nonexistent upstream binary.
	cfgPath := filepath.Join(tmp, "kernveil.json")
	cfg := config.DefaultConfig()
	cfg.Audit.Path = filepath.Join(tmp, "audit.jsonl")
	rawCfg, _ := json.Marshal(cfg)
	_ = os.WriteFile(cfgPath, rawCfg, 0o600)
	// Nonexistent upstream binary -> ExitRuntimeError (and with --session-id exercises auth store wiring failure on missing keyring).
	if code, _, _ := runCLIWithIO([]string{"proxy", "--config", cfgPath, "--", filepath.Join(tmp, "does-not-exist-bin")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError starting missing upstream, got %d", code)
	}
	// Fake helper binary echoes empty / exits cleanly so gw.Run + auth wiring run if needed: test invalid identity-dir in proxy --session-id.
	if code, _, _ := runCLIWithIO([]string{"proxy", "--config", cfgPath, "--identity-dir", filepath.Join(tmp, "missing-id"), "--session-id", "kvs-missing", "--", filepath.Join(tmp, "does-not-exist-bin")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError with --session-id missing upstream, got %d", code)
	}
	// Launch self test binary with -test.run=TestM081NonExistentHelper to exercise gateway initialization, --session-id auth store failure, and shutdown.
	if selfExe, err := os.Executable(); err == nil {
		// 1. Clean proxy with --session-id exercises auth store wiring, SetSessionID, SetAuthorization, and gw.Run.
		if code, _, _ := runCLIWithIO([]string{"proxy", "--config", cfgPath, "--identity-dir", filepath.Join(tmp, "id-ok"), "--approval-dir", filepath.Join(tmp, "app-ok"), "--session-id", "kvs-ok", "--", selfExe, "-test.run=^$"}); code != ExitOK {
			t.Fatalf("expected ExitOK with --session-id clean proxy EOF, got %d", code)
		}
		// 2. Corrupt approval dir when --session-id set -> ExitRuntimeError at openAuthServiceFromDirs.
		blocker := filepath.Join(tmp, "blocker-app")
		_ = os.WriteFile(blocker, []byte("x"), 0o600)
		if code, _, _ := runCLIWithIO([]string{"proxy", "--config", cfgPath, "--approval-dir", blocker, "--session-id", "kvs-bad", "--", selfExe, "-test.run=^$"}); code != ExitRuntimeError {
			t.Fatalf("expected ExitRuntimeError with blocked approval dir, got %d", code)
		}
	}
	// Invalid profile JSON/path on --profile.
	if sandbox.CheckSupported() != nil {
		if code, _, _ := runCLIWithIO([]string{"proxy", "--config", cfgPath, "--profile", profPath, "--", "echo"}); code != ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig for unsupported --profile on proxy, got %d", code)
		}
	}

	// 4. kernveil tools usage, list/inspect bad config/missing upstream.
	if code, _, _ := runCLIWithIO([]string{"tools"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty tools args, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"tools", "list", "--config", cfgPath}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on tools list without --, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"tools", "list", "--config", filepath.Join(tmp, "missing.json"), "--", "echo"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on tools list bad config, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"tools", "list", "--config", cfgPath, "--", filepath.Join(tmp, "does-not-exist-bin")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on tools list nonexistent upstream, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"tools", "inspect", "--config", cfgPath, "--tool", "x", "--", filepath.Join(tmp, "does-not-exist-bin")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on tools inspect nonexistent upstream, got %d", code)
	}
	if sandbox.CheckSupported() != nil {
		if code, _, _ := runCLIWithIO([]string{"tools", "list", "--config", cfgPath, "--profile", profPath, "--", "echo"}); code != ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig on tools list unsupported --profile, got %d", code)
		}
	}

	// 5. install plan / apply / pkg / artifact error branches.
	if code, _, _ := runCLIWithIO([]string{"install", "plan"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty install plan, got %d", code)
	}
	lockOutside := filepath.Join(tmp, "outside.json")
	_ = os.WriteFile(lockOutside, []byte(`{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0"}}}`), 0o600)
	ws := filepath.Join(tmp, "ws")
	_ = os.MkdirAll(ws, 0o750)
	if code, _, _ := runCLIWithIO([]string{"install", "plan", "--ecosystem", pkgid.EcosystemNPM, "--target-dir", ws, "--lockfile", lockOutside, "--output", filepath.Join(tmp, "plan.json")}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig when lockfile is outside target-dir, got %d", code)
	}
	lockInside := filepath.Join(ws, "package-lock.json")
	_ = os.WriteFile(lockInside, []byte(`{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0"}}}`), 0o600)
	planOut := filepath.Join(tmp, "plan.json")
	if code, _, _ := runCLIWithIO([]string{"install", "plan", "--ecosystem", pkgid.EcosystemNPM, "--target-dir", ws, "--lockfile", lockInside, "--output", planOut, "--policy", filepath.Join(tmp, "missing-policy.json")}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig when policy file missing, got %d", code)
	}
	// Missing --plan or corrupt plan in install apply.
	if code, _, _ := runCLIWithIO([]string{"install", "apply"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty install apply, got %d", code)
	}
	corruptPlan := filepath.Join(tmp, "corrupt-plan.json")
	_ = os.WriteFile(corruptPlan, []byte("{bad"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"install", "apply", "--plan", corruptPlan, "--dry-run"}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on corrupt plan, got %d", code)
	}
	// Creating plan with unverified package yields ExitPolicyDenied and writes no approved plan.
	if code, _, _ := runCLIWithIO([]string{"install", "plan", "--ecosystem", pkgid.EcosystemNPM, "--target-dir", ws, "--lockfile", lockInside, "--output", planOut}); code != ExitPolicyDenied {
		t.Fatalf("expected ExitPolicyDenied for unverified/empty-meta lockfile plan, got %d", code)
	}
	// Dry-run when plan was not emitted fails closed with ExitIntegrityFailed.
	if code, _, _ := runCLIWithIO([]string{"install", "apply", "--plan", planOut, "--dry-run"}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on missing/unemitted plan, got code=%d", code)
	}
	// Without --confirm on corrupt/missing plan fails closed.
	if code, _, _ := runCLIWithIO([]string{"install", "apply", "--plan", corruptPlan}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed without --confirm on corrupt plan, got %d", code)
	}
	// install verify usage & missing/corrupt plan paths.
	if code, _, _ := runCLIWithIO([]string{"install", "verify"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty install verify, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"install", "verify", "--plan", corruptPlan}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on corrupt verify plan, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"install", "verify", "--plan", planOut, "--json"}); code != ExitPolicyDenied && code != ExitIntegrityFailed {
		t.Fatalf("expected denial/integrity failure verifying unverified plan, got %d", code)
	}
	// Artifact verify error paths: missing file, bad digest syntax, size mismatch + JSON.
	if code, _, _ := runCLIWithIO([]string{"artifact", "verify"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty artifact verify, got %d", code)
	}
	artFile := filepath.Join(tmp, "blob.bin")
	_ = os.WriteFile(artFile, []byte("abc"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"artifact", "verify", "--file", artFile, "--sha256", "not-hex"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on invalid digest flag, got %d", code)
	}
	if code, out, _ := runCLIWithIO([]string{"artifact", "verify", "--file", artFile, "--sha256", strings.Repeat("0", 64), "--json"}); code != ExitIntegrityFailed || !strings.Contains(out, `"verified": false`) {
		t.Fatalf("expected ExitIntegrityFailed JSON on mismatched digest, got code=%d out=%q", code, out)
	}
}
