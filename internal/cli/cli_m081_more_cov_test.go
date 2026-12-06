package cli_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/tooltrust"
)

func TestCLI_M081_DiscoverAndProfileErrorBranches(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Audit.Path = filepath.Join(tmp, "audit.jsonl")
	cfg.Trust.Path = filepath.Join(tmp, "trust.json")
	cfg.Execution.AllowedEnv = append(cfg.Execution.AllowedEnv, "KERNVEIL_M081_HELPER_ROLE")
	ts, err := tooltrust.Open(cfg.Trust.Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.Save()

	env := append(os.Environ(), "KERNVEIL_M081_HELPER_ROLE=mcp-server")
	res, err := cli.Discover(context.Background(), cfg, []string{exe, "-test.run=^TestM081SubprocessHelper$"}, env, ts)
	if err != nil || len(res.Tools) != 1 || res.Tools[0].Name != "safe_echo" {
		t.Fatalf("Discover failed: err=%v res=%+v", err, res)
	}
	if _, err := cli.Discover(context.Background(), cfg, nil, env, ts); err == nil {
		t.Fatal("expected Discover error for empty command")
	}

	// Write kernveil.json & valid JSON profile file and exercise runRun / tools list --profile branches off Linux.
	cfgBytes, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(tmp, "kernveil.json")
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)
	profPath := filepath.Join(tmp, "prof.json")
	profBytes, _ := sandbox.EncodeProfile(sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "m081",
		Mode:               sandbox.ModeConfined,
		WorkDir:            "/srv/ws",
		ReadRoots:          []string{"/srv/ws"},
		WriteRoots:         []string{"/srv/ws/out"},
		ExecRoots:          []string{"/bin"},
		AllowedExecutables: []string{"/bin/sh"},
		EnvAllowlist:       []string{"PATH"},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		Limits:             sandbox.Limits{MaxProcesses: 16, MaxOpenFiles: 64},
		RequiredControls:   sandbox.MandatoryControls(),
	})
	_ = os.WriteFile(profPath, profBytes, 0o600)

	if runtime.GOOS != "linux" {
		if code, out, errOut := execCLI(t, "", "run", "--profile", profPath, "--timeout", "15", "--json", "--", "/bin/sh", "-c", "true"); code != cli.ExitUsageOrConfig || !strings.Contains(out, "SANDBOX_UNSUPPORTED_PLATFORM") {
			t.Fatalf("expected SANDBOX_UNSUPPORTED_PLATFORM JSON on non-Linux run, code=%d out=%q err=%q", code, out, errOut)
		}
		mustCLI(t, cli.ExitUsageOrConfig, "run", "--profile", profPath, "--timeout", "15", "--", "/bin/sh", "-c", "true")
		mustCLI(t, cli.ExitUsageOrConfig, "tools", "list", "--config", cfgPath, "--profile", profPath, "--", "/bin/sh")
		mustCLI(t, cli.ExitUsageOrConfig, "tools", "inspect", "--config", cfgPath, "--tool", "safe_echo", "--profile", profPath, "--", "/bin/sh")
	}

	// Unknown top-level / subcommand usage exits cleanly.
	for _, args := range [][]string{
		{},
		{"--help"},
		{"does-not-exist"},
		{"audit"},
		{"audit", "unknown"},
		{"sandbox"},
		{"sandbox", "unknown"},
		{"session"},
		{"session", "unknown"},
		{"policy"},
		{"policy", "unknown"},
		{"tools"},
		{"trust"},
		{"identity"},
		{"identity", "unknown"},
		{"capability"},
		{"capability", "unknown"},
		{"approval"},
		{"approval", "unknown"},
		{"recovery"},
		{"recovery", "unknown"},
		{"snapshot"},
		{"snapshot", "unknown"},
		{"evidence"},
		{"evidence", "unknown"},
		{"incident"},
		{"audit", "checkpoint"},
		{"audit", "checkpoint", "unknown"},
	} {
		want := cli.ExitUsageOrConfig
		if len(args) == 1 && args[0] == "--help" {
			want = cli.ExitOK
		}
		if code, _, _ := execCLI(t, "", args...); code != want {
			t.Errorf("kernveil %v: code=%d want=%d", args, code, want)
		}
	}
}
