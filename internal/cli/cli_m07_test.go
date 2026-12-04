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

	"github.com/aaryx/kernveil/internal/cli"
)

func runCLIWithOutput(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), args, cli.IO{
		Stdin:   strings.NewReader(""),
		Stdout:  &stdout,
		Stderr:  &stderr,
		Environ: []string{"PATH=" + os.Getenv("PATH")},
	})
	return code, stdout.String(), stderr.String()
}

func TestCLI_Mission07VersionDoctorAndDiagnostics(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kernveil.json")
	badCfgPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badCfgPath, []byte(`{"schema_version":999}`), 0o600)

	if code, out, _ := runCLIWithOutput(t, "version", "--json"); code != cli.ExitOK {
		t.Fatalf("version --json failed: %d", code)
	} else {
		var v map[string]any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("decode version json: %v", err)
		}
		for _, k := range []string{"version", "commit", "channel", "build_status", "module_path"} {
			if _, ok := v[k]; !ok {
				t.Fatalf("missing key %q in version --json: %s", k, out)
			}
		}
		if v["module_path"] != "github.com/aaryx/kernveil" {
			t.Fatalf("module_path = %v", v["module_path"])
		}
	}

	if code, out, _ := runCLIWithOutput(t, "version"); code != cli.ExitOK || !strings.Contains(out, "channel=") {
		t.Fatalf("plain version failed: code=%d out=%s", code, out)
	}

	if code := runCLIForCov(t, "init", "--output", cfgPath); code != cli.ExitOK {
		t.Fatalf("init failed: %d", code)
	}
	if code := runCLIForCov(t, "init", "--output", cfgPath); code != cli.ExitUsageOrConfig {
		t.Fatalf("init overwrite without --force should fail: %d", code)
	}

	if code, out, _ := runCLIWithOutput(t, "doctor", "--config", cfgPath, "--json"); code != cli.ExitOK {
		t.Fatalf("doctor --config valid failed: %d", code)
	} else {
		var rep map[string]any
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if rep["config_status"] != "valid" || rep["module_path"] != "github.com/aaryx/kernveil" {
			t.Fatalf("unexpected doctor report: %s", out)
		}
	}

	if code, _, _ := runCLIWithOutput(t, "doctor", "--config", badCfgPath, "--json"); code != cli.ExitUsageOrConfig {
		t.Fatalf("doctor --config invalid json expected exit 2, got %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "doctor", "--config", badCfgPath); code != cli.ExitUsageOrConfig {
		t.Fatalf("doctor --config invalid plain expected exit 2, got %d", code)
	}
}

func TestCLI_Mission07NegativeAndErrorBranches(t *testing.T) {
	dir := t.TempDir()
	profPath := filepath.Join(dir, "sandbox.json")
	cfgPath := filepath.Join(dir, "kernveil.json")
	_ = runCLIForCov(t, "init", "--output", cfgPath)

	// Sandbox doctor / init / run error paths
	if code, _, _ := runCLIWithOutput(t, "sandbox", "doctor", "--json"); code != cli.ExitOK {
		t.Fatalf("sandbox doctor --json failed: %d", code)
	}
	if runtime.GOOS == "linux" {
		if code, _, errOut := runCLIWithOutput(t, "sandbox", "init", "--output", profPath, "--workspace", dir, "--executable", "/bin/sh"); code != cli.ExitOK {
			t.Fatalf("sandbox init on linux failed: %d (%s)", code, errOut)
		}
		if code, _, _ := runCLIWithOutput(t, "sandbox", "init", "--output", profPath, "--workspace", dir, "--executable", "/bin/sh"); code != cli.ExitUsageOrConfig {
			t.Fatalf("sandbox init overwrite without --force should fail: %d", code)
		}
	} else {
		// On non-Linux hosts sandbox.NewStrictOffline rejects non-POSIX paths cleanly.
		if code, _, _ := runCLIWithOutput(t, "sandbox", "init", "--output", profPath, "--workspace", dir); code != cli.ExitUsageOrConfig {
			t.Fatalf("sandbox init non-linux expected fail-closed exit 2, got %d", code)
		}
	}
	if code, _, _ := runCLIWithOutput(t, "sandbox", "init", "--output", profPath, "--force", "--workspace", "relative/path"); code != cli.ExitUsageOrConfig {
		t.Fatalf("sandbox init relative workspace should fail: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "run", "--config", cfgPath); code != cli.ExitUsageOrConfig {
		t.Fatalf("run without command should fail: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "run", "--config", filepath.Join(dir, "missing.json"), "--", "echo", "hi"); code != cli.ExitUsageOrConfig {
		t.Fatalf("run missing config should fail: %d", code)
	}

	// Proxy argument and missing config/profile error branches
	if code, _, _ := runCLIWithOutput(t, "proxy", "--config", cfgPath); code != cli.ExitUsageOrConfig {
		t.Fatalf("proxy missing upstream should fail: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "proxy", "--config", filepath.Join(dir, "missing.json"), "--", "echo"); code != cli.ExitUsageOrConfig {
		t.Fatalf("proxy missing config should fail: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "proxy", "--config", cfgPath, "--profile", filepath.Join(dir, "missing-prof.json"), "--", "echo"); code != cli.ExitUsageOrConfig {
		t.Fatalf("proxy missing profile should fail: %d", code)
	}

	// Snapshot / Recovery / Cache / SBOM / Install missing/usage errors
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"snapshot"}, cli.ExitUsageOrConfig},
		{[]string{"snapshot", "create"}, cli.ExitUsageOrConfig},
		{[]string{"snapshot", "inspect"}, cli.ExitUsageOrConfig},
		{[]string{"recovery"}, cli.ExitUsageOrConfig},
		{[]string{"recovery", "plan"}, cli.ExitUsageOrConfig},
		{[]string{"recovery", "apply"}, cli.ExitUsageOrConfig},
		{[]string{"sbom", "--output", dir}, cli.ExitUsageOrConfig},
		{[]string{"cache", "unknown"}, cli.ExitUsageOrConfig},
		{[]string{"cache", "status", "--cache", filepath.Join(dir, "cache")}, cli.ExitOK},
		{[]string{"cache", "verify", "--cache", filepath.Join(dir, "cache"), "--json"}, cli.ExitOK},
		{[]string{"install", "apply", "--plan", filepath.Join(dir, "missing-plan.json")}, cli.ExitIntegrityFailed},
		{[]string{"identity", "unknown"}, cli.ExitUsageOrConfig},
		{[]string{"approval", "unknown"}, cli.ExitUsageOrConfig},
	} {
		if code, _, _ := runCLIWithOutput(t, tc.args...); code != tc.want {
			t.Fatalf("args %v: code=%d want=%d", tc.args, code, tc.want)
		}
	}
}
