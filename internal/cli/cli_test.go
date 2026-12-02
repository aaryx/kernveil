package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/cli"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestCLI_CoreCommandsAndNoSilentOverwrite(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), []string{"version", "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), `"runtime_ai_ml_deps": false`) {
		t.Fatalf("version failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "kernveil.json")

	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"init", "--output", cfgPath}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}

	// Second init without --force must refuse silent overwrite.
	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"init", "--output", cfgPath}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitUsageOrConfig {
		t.Fatalf("expected init without --force to fail with ExitUsageOrConfig, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"policy", "validate", "--config", cfgPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("policy validate failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = cli.Run(context.Background(), []string{"policy", "explain", "--config", cfgPath, "--tool", "unknown_tool", "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), `"allowed": false`) {
		t.Fatalf("policy explain failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Verify audit list & verify on real journal + tampered journal.
	auditPath := filepath.Join(tmp, "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.Append(context.Background(), audit.EventInput{
		SessionID: "s1", ActionCategory: "test", TargetIdentity: "srv/t", Decision: "DENY", ReasonCode: "POLICY_DEFAULT_DENY", Outcome: audit.OutcomeDenied, Mode: "GATEWAY",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()

	out.Reset()
	code = cli.Run(context.Background(), []string{"audit", "verify", "--audit", auditPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitOK || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("audit verify failed: code=%d out=%s", code, out.String())
	}

	raw, _ := os.ReadFile(auditPath)
	_ = os.WriteFile(auditPath, []byte(strings.Replace(string(raw), "POLICY_DEFAULT_DENY", "TAMPERED", 1)), 0o600)
	out.Reset()
	code = cli.Run(context.Background(), []string{"audit", "verify", "--audit", auditPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	if code != cli.ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed (4) on tampered audit, got %d", code)
	}
}

func TestCLI_DoctorHelpAuditListAndErrorPaths(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "kernveil.json")
	if code := cli.Run(context.Background(), []string{"init", "--output", cfgPath}, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); code != cli.ExitOK {
		t.Fatalf("init setup failed: %d", code)
	}
	badCfgPath := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badCfgPath, []byte(`{"mode":"CONFINED"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// Empty args and unknown command
	if code := cli.Run(context.Background(), nil, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitUsageOrConfig {
		t.Fatalf("empty args should fail with ExitUsageOrConfig, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := cli.Run(context.Background(), []string{"help"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitOK || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("help failed: code=%d out=%s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := cli.Run(context.Background(), []string{"nonexistent-cmd"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitUsageOrConfig {
		t.Fatalf("unknown command should fail with ExitUsageOrConfig, got %d", code)
	}

	// Plain version & Doctor (platform-aware for Linux CONFINED vs non-Linux unsupported)
	caps := sandbox.DetectCapabilities()
	out.Reset()
	errBuf.Reset()
	code := cli.Run(context.Background(), []string{"version"}, cli.IO{Stdout: &out, Stderr: &errBuf})
	wantVerMarker := "CONFINED mode: NOT AVAILABLE on this platform"
	if caps.Supported() {
		wantVerMarker = "CONFINED mode: available"
	}
	if code != cli.ExitOK || !strings.Contains(out.String(), wantVerMarker) {
		t.Fatalf("plain version failed: code=%d want=%q out=%s", code, wantVerMarker, out.String())
	}

	// Doctor valid & invalid config & json
	out.Reset()
	errBuf.Reset()
	wantConfinedJSON := `"confined_mode_ready": false`
	if caps.Supported() {
		wantConfinedJSON = `"confined_mode_ready": true`
	}
	if code := cli.Run(context.Background(), []string{"doctor", "--config", cfgPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitOK || !strings.Contains(out.String(), wantConfinedJSON) {
		t.Fatalf("doctor valid json failed: code=%d want=%q out=%s err=%s", code, wantConfinedJSON, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := cli.Run(context.Background(), []string{"doctor", "--config", badCfgPath}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitUsageOrConfig {
		t.Fatalf("doctor invalid config expected ExitUsageOrConfig, got %d", code)
	}

	// Policy explain plain text with valid JSON args and invalid JSON args
	out.Reset()
	errBuf.Reset()
	if code := cli.Run(context.Background(), []string{"policy", "explain", "--config", cfgPath, "--tool", "read", "--args", `{"path":"a.txt"}`}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitOK || !strings.Contains(out.String(), "Decision: DENY") {
		t.Fatalf("policy explain plain failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := cli.Run(context.Background(), []string{"policy", "explain", "--config", cfgPath, "--tool", "read", "--args", `{bad`}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitUsageOrConfig {
		t.Fatalf("policy explain bad args expected ExitUsageOrConfig, got %d", code)
	}
	if code := cli.Run(context.Background(), []string{"policy", "unknown"}, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); code != cli.ExitUsageOrConfig {
		t.Fatalf("unknown policy subcommand expected ExitUsageOrConfig, got %d", code)
	}

	// Package check validation errors (offline)
	for _, args := range [][]string{
		{"package"},
		{"package", "check", "--registry", "cargo", "--name", "serde"},
		{"package", "check", "--registry", "pypi", "--name", "requests", "--registry-url", "http://insecure.example.com"},
		{"package", "check", "--registry", "pypi", "--name", "requests", "--config", badCfgPath},
	} {
		if code := cli.Run(context.Background(), args, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); code != cli.ExitUsageOrConfig {
			t.Fatalf("args %v expected ExitUsageOrConfig, got %d", args, code)
		}
	}

	// Proxy usage validation
	if code := cli.Run(context.Background(), []string{"proxy", "--config", cfgPath}, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); code != cli.ExitUsageOrConfig {
		t.Fatalf("proxy without upstream expected ExitUsageOrConfig, got %d", code)
	}

	// Audit list (valid + missing + bad subcommand)
	auditPath := filepath.Join(tmp, "list.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(context.Background(), audit.EventInput{SessionID: "s1", ActionCategory: "test", TargetIdentity: "srv/x", Decision: "ALLOW", ReasonCode: "OK", Outcome: audit.OutcomeSucceeded, Mode: "GATEWAY"})
	_ = j.Close()

	out.Reset()
	errBuf.Reset()
	if code := cli.Run(context.Background(), []string{"audit", "list", "--audit", auditPath, "--limit", "5"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitOK || !strings.Contains(out.String(), "target=srv/x") {
		t.Fatalf("audit list failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := cli.Run(context.Background(), []string{"audit", "list", "--audit", auditPath, "--json"}, cli.IO{Stdout: &out, Stderr: &errBuf}); code != cli.ExitOK || !strings.Contains(out.String(), `"count": 1`) {
		t.Fatalf("audit list json failed: code=%d out=%s", code, out.String())
	}
	if code := cli.Run(context.Background(), []string{"audit", "list", "--audit", filepath.Join(tmp, "missing.jsonl")}, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); code != cli.ExitRuntimeError {
		t.Fatalf("audit list missing expected ExitRuntimeError, got %d", code)
	}
	if code := cli.Run(context.Background(), []string{"audit", "bogus"}, cli.IO{Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}); code != cli.ExitUsageOrConfig {
		t.Fatalf("audit bogus expected ExitUsageOrConfig, got %d", code)
	}
}
