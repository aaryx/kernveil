package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/sandbox"
)

func TestCLI_Mission08_ProxySandboxPackageAndUsagePaths(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kernveil.json")
	if code := runCLIForCov(t, "init", "--output", cfgPath); code != cli.ExitOK {
		t.Fatalf("init failed: %d", code)
	}
	badCfg := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badCfg, []byte(`{"schema_version":99,"mode":"GATEWAY"}`), 0o600)

	// 1. Proxy usage & error paths (fail closed on missing flags, bad config, nonexistent command).
	casesUsage := [][]string{
		{"proxy"},
		{"proxy", "--config", cfgPath},
		{"proxy", "--config", badCfg, "--", "echo", "hi"},
		{"sandbox"},
		{"sandbox", "unknown"},
		{"sandbox", "validate"},
		{"sandbox", "explain"},
		{"run"},
		{"run", "--profile", filepath.Join(dir, "missing.json"), "--", "echo"},
		{"package"},
		{"package", "unknown"},
		{"package", "verify"},
		{"identity"},
		{"identity", "unknown"},
		{"approval"},
		{"approval", "unknown"},
		{"capability"},
		{"capability", "unknown"},
		{"audit"},
		{"audit", "unknown"},
		{"audit", "checkpoint"},
		{"incident"},
		{"evidence"},
		{"snapshot"},
		{"recovery"},
		{"sbom"},
		{"cache"},
		{"install"},
		{"provenance", "root"},
		{"provenance", "root", "unknown"},
	}
	for _, argv := range casesUsage {
		if code, _, _ := runCLIWithOutput(t, argv...); code != cli.ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig for %v, got %d", argv, code)
		}
	}

	// 2. Proxy with --config valid + --profile on non-Linux fails closed cleanly without executing child.
	profPath := filepath.Join(dir, "prof.json")
	rawProf, err := sandbox.EncodeProfile(sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "m08-cov",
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
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(profPath, rawProf, 0o600)

	if runtime.GOOS != "linux" {
		if code, _, _ := runCLIWithOutput(t, "proxy", "--config", cfgPath, "--profile", profPath, "--", "/bin/sh"); code != cli.ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig for proxy --profile on %s, got %d", runtime.GOOS, code)
		}
		if code, _, _ := runCLIWithOutput(t, "run", "--profile", profPath, "--json", "--", "/bin/sh"); code != cli.ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig for run --json on %s, got %d", runtime.GOOS, code)
		}
		if code, _, _ := runCLIWithOutput(t, "run", "--profile", profPath, "--", "/bin/sh"); code != cli.ExitUsageOrConfig {
			t.Fatalf("expected ExitUsageOrConfig for run plain on %s, got %d", runtime.GOOS, code)
		}
	}

	// 3. Sandbox doctor plain, validate --structural-only (plain & json), explain (plain & json), session list.
	codeDoc, docOut, _ := runCLIWithOutput(t, "sandbox", "doctor")
	if runtime.GOOS == "linux" {
		if codeDoc != cli.ExitOK {
			t.Fatalf("sandbox doctor plain failed on linux: %d", codeDoc)
		}
	} else if codeDoc != cli.ExitUsageOrConfig {
		t.Fatalf("sandbox doctor plain on %s expected exit 2, got %d (%s)", runtime.GOOS, codeDoc, docOut)
	}

	if code, out, errOut := runCLIWithOutput(t, "sandbox", "validate", "--structural-only", "--profile", profPath, "--json"); code != cli.ExitOK || !strings.Contains(out, `"profile_digest"`) {
		t.Fatalf("sandbox validate --structural-only --json failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := runCLIWithOutput(t, "sandbox", "validate", "--structural-only", "--profile", profPath); code != cli.ExitOK {
		t.Fatalf("sandbox validate --structural-only plain failed: %d", code)
	}
	if code, out, _ := runCLIWithOutput(t, "sandbox", "explain", "--profile", profPath, "--json"); code != cli.ExitOK || !strings.Contains(out, `"controls"`) {
		t.Fatalf("sandbox explain --json failed: code=%d out=%s", code, out)
	}
	if code, _, _ := runCLIWithOutput(t, "sandbox", "explain", "--profile", profPath); code != cli.ExitOK {
		t.Fatalf("sandbox explain plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "session", "list", "--state-dir", filepath.Join(dir, "empty-sessions"), "--json"); code != cli.ExitOK {
		t.Fatalf("session list empty failed: %d", code)
	}

	// 4. Package / supply error branches (local missing file, unapproved registry/osv).
	if code, _, _ := runCLIWithOutput(t, "package", "verify", "--ecosystem", "npm", "--pkg", "missing@1.0.0", "--registry", "http://127.0.0.1:1"); code == cli.ExitOK {
		t.Fatal("expected non-zero exit when registry URL uses http without --allow-insecure-registry")
	}
	if code, _, _ := runCLIWithOutput(t, "cache", "status", "--cache", filepath.Join(dir, "cache")); code != cli.ExitOK {
		t.Fatalf("cache status empty dir failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "cache", "verify", "--cache", filepath.Join(dir, "cache")); code != cli.ExitOK {
		t.Fatalf("cache verify empty dir failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "cache", "bogus"); code != cli.ExitUsageOrConfig {
		t.Fatalf("cache bogus expected exit 2, got %d", code)
	}

	// 5. Recovery, snapshot, identity & approval inspect/list/error paths.
	workDir := filepath.Join(dir, "work")
	_ = os.MkdirAll(workDir, 0o750)
	_ = os.WriteFile(filepath.Join(workDir, "f.txt"), []byte("one"), 0o600)
	snapsDir := filepath.Join(dir, "snaps")
	recDir := filepath.Join(dir, "rec")

	if code, _, _ := runCLIWithOutput(t, "snapshot", "list", "--snapshot-dir", snapsDir, "--json"); code != cli.ExitOK {
		t.Fatalf("snapshot list empty failed: %d", code)
	}
	codeSnap, snapOut, snapErr := runCLIWithOutput(t, "snapshot", "create", "--snapshot-dir", snapsDir, "--root", workDir, "--session", "kvs-cli08", "--label", "pre", "--json")
	if codeSnap != cli.ExitOK {
		t.Fatalf("snapshot create json failed: code=%d out=%s err=%s", codeSnap, snapOut, snapErr)
	}
	var snapObj struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal([]byte(snapOut), &snapObj); err != nil || snapObj.SnapshotID == "" {
		t.Fatalf("decode snapshot_id: %v (%s)", err, snapOut)
	}
	if code, _, _ := runCLIWithOutput(t, "snapshot", "inspect", "--snapshot-dir", snapsDir, "--id", snapObj.SnapshotID); code != cli.ExitOK {
		t.Fatalf("snapshot inspect plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "snapshot", "verify", "--snapshot-dir", snapsDir, "--id", snapObj.SnapshotID); code != cli.ExitOK {
		t.Fatalf("snapshot verify plain failed: %d", code)
	}
	_ = os.WriteFile(filepath.Join(workDir, "f.txt"), []byte("two"), 0o600)
	codePlan, planOut, planErr := runCLIWithOutput(t, "recovery", "plan", "--snapshot-dir", snapsDir, "--recovery-dir", recDir, "--snapshot", snapObj.SnapshotID, "--root", workDir, "--json")
	if codePlan != cli.ExitOK {
		t.Fatalf("recovery plan failed: code=%d out=%s err=%s", codePlan, planOut, planErr)
	}
	var planObj struct {
		PlanID string `json:"plan_id"`
	}
	if err := json.Unmarshal([]byte(planOut), &planObj); err != nil || planObj.PlanID == "" {
		t.Fatalf("decode plan_id: %v (%s)", err, planOut)
	}
	if code, _, _ := runCLIWithOutput(t, "recovery", "inspect", "--snapshot-dir", snapsDir, "--recovery-dir", recDir, "--id", planObj.PlanID); code != cli.ExitOK {
		t.Fatalf("recovery inspect plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "recovery", "preview", "--snapshot-dir", snapsDir, "--recovery-dir", recDir, "--id", planObj.PlanID, "--json"); code != cli.ExitOK {
		t.Fatalf("recovery preview json failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "recovery", "inspect", "--snapshot-dir", snapsDir, "--recovery-dir", recDir, "--id", "kvplan-0000000000000000", "--json"); code != cli.ExitIntegrityFailed {
		t.Fatalf("recovery inspect missing expected ExitIntegrityFailed, got %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "recovery", "verify", "--snapshot-dir", snapsDir, "--recovery-dir", recDir, "--id", "kvplan-0000000000000000", "--json"); code != cli.ExitIntegrityFailed {
		t.Fatalf("recovery verify missing expected ExitIntegrityFailed, got %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "recovery", "bogus"); code != cli.ExitUsageOrConfig {
		t.Fatalf("recovery bogus expected exit 2, got %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "identity", "inspect", "--identity-dir", filepath.Join(dir, "id")); code != cli.ExitOK {
		t.Fatalf("identity inspect empty failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "approval", "list", "--approval-dir", filepath.Join(dir, "app")); code != cli.ExitOK {
		t.Fatalf("approval list empty failed: %d", code)
	}
}
