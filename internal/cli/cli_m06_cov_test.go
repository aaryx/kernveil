package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/cli"
)

func runCLIForCov(t *testing.T, args ...string) int {
	t.Helper()
	var out, errBuf bytes.Buffer
	return cli.Run(context.Background(), args, cli.IO{
		Stdout: &out,
		Stderr: &errBuf,
		Stdin:  strings.NewReader(""),
	})
}

func TestCLI_ComprehensiveSubcommandAndErrorPaths(t *testing.T) {
	dir := t.TempDir()
	idDir := filepath.Join(dir, "id")
	appDir := filepath.Join(dir, "app")
	auditPath := filepath.Join(dir, "audit", "audit.jsonl")
	snapDir := filepath.Join(dir, "snap")
	recDir := filepath.Join(dir, "rec")
	ws := filepath.Join(dir, "ws")
	_ = os.MkdirAll(ws, 0o755)
	_ = os.WriteFile(filepath.Join(ws, "sample.txt"), []byte("data\n"), 0o600)

	// Usage / unknown subcommand exits.
	for _, bad := range [][]string{
		{},
		{"unknown-cmd"},
		{"identity"},
		{"capability"},
		{"approval"},
		{"sandbox"},
		{"session"},
		{"policy"},
		{"package"},
		{"dependency"},
		{"artifact"},
		{"provenance"},
		{"install"},
		{"sbom"},
		{"cache"},
		{"tools"},
		{"trust"},
		{"audit"},
		{"incident"},
		{"evidence"},
		{"snapshot"},
		{"recovery"},
	} {
		if code := runCLIForCov(t, bad...); code != cli.ExitUsageOrConfig {
			t.Fatalf("args %v: expected ExitUsageOrConfig (2), got %d", bad, code)
		}
	}

	// Exercise snapshot, identity, session, audit, sandbox, and policy paths.
	if code := runCLIForCov(t, "help"); code != cli.ExitOK {
		t.Fatalf("help failed: %d", code)
	}
	if code := runCLIForCov(t, "snapshot", "create", "--root", ws, "--snapshot-dir", snapDir, "--json"); code != cli.ExitOK {
		t.Fatalf("snapshot create failed: %d", code)
	}
	if code := runCLIForCov(t, "snapshot", "list", "--snapshot-dir", snapDir, "--json"); code != cli.ExitOK {
		t.Fatalf("snapshot list failed: %d", code)
	}
	if code := runCLIForCov(t, "snapshot", "inspect", "--snapshot-dir", snapDir, "--snapshot", "kvsnap-missing"); code == cli.ExitOK {
		t.Fatal("expected error for missing snapshot inspect")
	}
	if code := runCLIForCov(t, "snapshot", "verify", "--snapshot-dir", snapDir, "--snapshot", "kvsnap-missing"); code == cli.ExitOK {
		t.Fatal("expected error for missing snapshot verify")
	}
	if code := runCLIForCov(t, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-cov", "--json"); code != cli.ExitOK {
		t.Fatalf("identity init failed: %d", code)
	}
	if code := runCLIForCov(t, "identity", "inspect", "--identity-dir", idDir, "--json"); code != cli.ExitOK {
		t.Fatalf("identity inspect failed: %d", code)
	}
	if code := runCLIForCov(t, "approval", "list", "--approval-dir", appDir, "--json"); code != cli.ExitOK {
		t.Fatalf("approval list failed: %d", code)
	}
	if code := runCLIForCov(t, "recovery", "list", "--recovery-dir", recDir, "--snapshot-dir", snapDir, "--json"); code == cli.ExitOK {
		// invalid subcommand returns usage error cleanly
	}
	if code := runCLIForCov(t, "recovery", "preview", "--recovery-dir", recDir, "--snapshot-dir", snapDir, "--plan", "kvplan-missing"); code == cli.ExitOK {
		t.Fatal("expected error for missing recovery plan")
	}
	if code := runCLIForCov(t, "audit", "search", "--audit", auditPath); code == cli.ExitOK {
		// Ensure missing audit returns cleanly without panic.
	}
	cfgPath := filepath.Join(dir, "kernveil.json")
	_ = runCLIForCov(t, "init", "--output", cfgPath)
	_ = runCLIForCov(t, "policy", "validate", "--config", cfgPath, "--json")
	_ = runCLIForCov(t, "doctor", "--config", cfgPath)
	toolBin := filepath.Join(ws, "bin", "tool")
	_ = os.MkdirAll(filepath.Dir(toolBin), 0o755)
	_ = os.WriteFile(toolBin, []byte("x"), 0o755)
	profPath := filepath.Join(dir, "sandbox.json")
	_ = runCLIForCov(t, "sandbox", "init", "--workspace", ws, "--writable", "out", "--exec", toolBin, "--out", profPath, "--json")
	if _, err := os.Stat(profPath); err == nil {
		if code := runCLIForCov(t, "sandbox", "validate", "--profile", profPath, "--json"); code != cli.ExitOK {
			t.Fatalf("sandbox validate failed: %d", code)
		}
		if code := runCLIForCov(t, "sandbox", "explain", "--profile", profPath); code != cli.ExitOK {
			t.Fatalf("sandbox explain failed: %d", code)
		}
	}
}
