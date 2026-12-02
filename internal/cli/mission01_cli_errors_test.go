package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/cli"
)

func TestCLI_UsageErrors(t *testing.T) {
	cases := [][]string{
		{},
		{"bogus-command"},
		{"policy"},
		{"policy", "bogus"},
		{"policy", "validate"},
		{"policy", "explain"},
		{"policy", "simulate"},
		{"audit"},
		{"audit", "bogus"},
		{"tools"},
		{"tools", "bogus"},
		{"tools", "list"},
		{"tools", "inspect"},
		{"tools", "fingerprint"},
		{"trust"},
		{"trust", "bogus"},
		{"trust", "enroll"},
		{"trust", "list"},
		{"trust", "revoke"},
		{"package"},
	}
	for _, args := range cases {
		code, _, errOut := runCLI(t, args...)
		if code != cli.ExitUsageOrConfig {
			t.Fatalf("args %v: expected usage exit 2, got %d (stderr=%s)", args, code, errOut)
		}
	}
}

func TestCLI_VersionAndHelp(t *testing.T) {
	code, out, _ := runCLI(t, "version", "--json")
	if code != cli.ExitOK || !strings.Contains(out, "version") {
		t.Fatalf("version --json failed: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "version")
	if code != cli.ExitOK || !strings.Contains(out, "CONFINED") {
		t.Fatalf("version text failed: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "help")
	if code != cli.ExitOK || !strings.Contains(out, "Usage:") {
		t.Fatalf("help failed: %d", code)
	}
	code, out, _ = runCLI(t, "doctor", "--json")
	if code != cli.ExitOK || !strings.Contains(out, "confined_mode_ready") {
		t.Fatalf("doctor failed: %d %s", code, out)
	}
}

func TestCLI_InitAndPolicyValidate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kernveil.json")
	code, _, errOut := runCLI(t, "init", "--output", cfgPath)
	if code != cli.ExitOK {
		t.Fatalf("init failed: %d %s", code, errOut)
	}
	// Existing file without --force must be refused.
	if code, _, _ = runCLI(t, "init", "--output", cfgPath); code != cli.ExitUsageOrConfig {
		t.Fatalf("expected refusal to overwrite config, got %d", code)
	}
	code, out, _ := runCLI(t, "policy", "validate", "--config", cfgPath, "--json")
	if code != cli.ExitOK {
		t.Fatalf("policy validate failed: %d %s", code, out)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil || res["valid"] != true {
		t.Fatalf("unexpected validate output: %s", out)
	}

	// Invalid config file must fail with exit 2.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema_version":1,"mode":"CONFINED"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ = runCLI(t, "policy", "validate", "--config", bad, "--json"); code != cli.ExitUsageOrConfig {
		t.Fatalf("expected invalid config exit 2, got %d", code)
	}
	if code, _, _ = runCLI(t, "doctor", "--config", bad); code != cli.ExitUsageOrConfig {
		t.Fatalf("expected doctor invalid config exit 2, got %d", code)
	}
}

func TestCLI_PolicyExplainAndSimulateText(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeSimConfig(t, dir)

	code, out, _ := runCLI(t, "policy", "explain", "--config", cfgPath, "--tool", "deploy")
	if code != cli.ExitOK || !strings.Contains(out, "POLICY_TRUST_REQUIRED") {
		t.Fatalf("unexpected explain output: %d %s", code, out)
	}
	code, out, _ = runCLI(t, "policy", "simulate", "--config", cfgPath, "--tool", "deploy",
		"--trust-state", "TRUSTED", "--args", `{"x":1}`)
	if code != cli.ExitOK || !strings.Contains(out, "SIMULATED") {
		t.Fatalf("unexpected simulate output: %d %s", code, out)
	}
	if code, _, _ = runCLI(t, "policy", "simulate", "--config", cfgPath, "--tool", "x", "--args", "not-json"); code != cli.ExitUsageOrConfig {
		t.Fatalf("expected invalid args usage error, got %d", code)
	}
}

func TestCLI_AuditListAndVerify(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if code, _, errOut := runCLI(t, "audit", "list", "--audit", path); code != cli.ExitRuntimeError {
		t.Fatalf("expected runtime error for missing journal, got %d (%s)", code, errOut)
	}
	// Create a valid one-record journal through the audit package behavior via verify of
	// an empty file (valid, zero records).
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runCLI(t, "audit", "verify", "--audit", path, "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"valid": true`) {
		t.Fatalf("expected valid empty journal, got %d %s", code, out)
	}
	if code, _, _ = runCLI(t, "audit", "list", "--audit", path); code != cli.ExitOK {
		t.Fatalf("empty journal list should succeed, got %d", code)
	}
}

func TestCLI_TrustInvalidArguments(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	if code, _, _ := runCLI(t, "trust", "enroll", "--trust", trustPath, "--server", "s", "--tool", "t", "--fingerprint", "badhex"); code != cli.ExitUsageOrConfig {
		t.Fatal("expected invalid fingerprint usage error")
	}
	if code, _, _ := runCLI(t, "trust", "enroll", "--trust", trustPath, "--server", "s", "--tool", "t"); code != cli.ExitUsageOrConfig {
		t.Fatal("expected missing fingerprint usage error")
	}
	if code, _, _ := runCLI(t, "trust", "revoke", "--trust", trustPath, "--server", "s"); code != cli.ExitUsageOrConfig {
		t.Fatal("expected missing tool usage error")
	}
	// Config-backed trust path resolution.
	cfgPath := writeSimConfig(t, dir)
	if code, _, _ := runCLI(t, "trust", "list", "--config", cfgPath); code != cli.ExitOK {
		t.Fatal("expected config-backed trust list to succeed")
	}
}

func TestCLI_ToolsFingerprintInvalidManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`{"name":"t"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "tools", "fingerprint", "--manifest", path); code != cli.ExitUsageOrConfig {
		t.Fatal("expected missing server_id rejection")
	}
	if err := os.WriteFile(path, []byte(`{not-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "tools", "fingerprint", "--manifest", path); code != cli.ExitUsageOrConfig {
		t.Fatal("expected malformed manifest rejection")
	}
	if code, _, _ := runCLI(t, "tools", "fingerprint", "--manifest", filepath.Join(dir, "missing.json")); code != cli.ExitRuntimeError {
		t.Fatal("expected missing manifest runtime error")
	}
}

func TestCLI_PackageInvalidRegistry(t *testing.T) {
	if code, _, _ := runCLI(t, "package", "check", "--registry", "bogus", "--name", "x"); code != cli.ExitUsageOrConfig {
		t.Fatal("expected unsupported registry rejection")
	}
}
