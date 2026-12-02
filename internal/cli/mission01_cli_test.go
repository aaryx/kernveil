package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/cli"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.Run(context.Background(), args, cli.IO{
		Stdin:   strings.NewReader(""),
		Stdout:  &out,
		Stderr:  &errOut,
		Environ: os.Environ(),
	})
	return code, out.String(), errOut.String()
}

func TestCLI_ToolsFingerprintIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "tool.json")
	body := `{
		"server_id":"srv-a",
		"name":"fs_read",
		"description":"read",
		"input_schema":{"type":"object","properties":{"path":{"type":"string"}}}
	}`
	if err := os.WriteFile(manifest, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out1, errOut := runCLI(t, "tools", "fingerprint", "--manifest", manifest, "--json")
	if code != cli.ExitOK {
		t.Fatalf("fingerprint failed: code=%d err=%s", code, errOut)
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(out1), &first); err != nil {
		t.Fatalf("invalid JSON: %v (%s)", err, out1)
	}
	fp, ok := first["fingerprint"].(string)
	if !ok || len(fp) != 64 {
		t.Fatalf("unexpected fingerprint output: %s", out1)
	}

	// A semantically identical manifest with reordered keys must match.
	reordered := `{"name":"fs_read","server_id":"srv-a","input_schema":{"properties":{"path":{"type":"string"}},"type":"object"},"description":"read"}`
	if err := os.WriteFile(manifest, []byte(reordered), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out2, _ := runCLI(t, "tools", "fingerprint", "--manifest", manifest, "--json")
	if code != cli.ExitOK {
		t.Fatalf("second fingerprint failed: %d", code)
	}
	var second map[string]any
	_ = json.Unmarshal([]byte(out2), &second)
	if second["fingerprint"] != fp {
		t.Fatalf("equivalent manifest produced different fingerprint: %v vs %v", second["fingerprint"], fp)
	}
}

func TestCLI_TrustEnrollListRevoke(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	fp := strings.Repeat("ab", 32)

	code, out, errOut := runCLI(t, "trust", "enroll", "--trust", trustPath,
		"--server", "srv-a", "--tool", "fs_read", "--fingerprint", fp, "--json")
	if code != cli.ExitOK {
		t.Fatalf("enroll failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if !strings.Contains(out, "TRUSTED") {
		t.Fatalf("unexpected enroll output: %s", out)
	}

	code, out, _ = runCLI(t, "trust", "list", "--trust", trustPath, "--json")
	if code != cli.ExitOK || !strings.Contains(out, fp) {
		t.Fatalf("trust list missing enrollment: code=%d out=%s", code, out)
	}

	// Silent overwrite with a different fingerprint must be refused.
	code, _, errOut = runCLI(t, "trust", "enroll", "--trust", trustPath,
		"--server", "srv-a", "--tool", "fs_read", "--fingerprint", strings.Repeat("cd", 32))
	if code != cli.ExitUsageOrConfig {
		t.Fatalf("expected refusal of silent overwrite, got code=%d", code)
	}
	if !strings.Contains(errOut, "replace") {
		t.Fatalf("expected explicit --replace guidance, got %s", errOut)
	}

	code, _, _ = runCLI(t, "trust", "revoke", "--trust", trustPath, "--server", "srv-a", "--tool", "fs_read")
	if code != cli.ExitOK {
		t.Fatalf("revoke failed: %d", code)
	}
	code, out, _ = runCLI(t, "trust", "list", "--trust", trustPath, "--json")
	if code != cli.ExitOK || !strings.Contains(out, "REVOKED") {
		t.Fatalf("expected REVOKED record, got %s", out)
	}
}

func TestCLI_TrustCorruptionFailsClosed(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(trustPath, []byte(`{"schema_version":1,"records":[],"digest":"bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI(t, "trust", "list", "--trust", trustPath)
	if code != cli.ExitIntegrityFailed {
		t.Fatalf("expected integrity failure exit code, got %d", code)
	}
	if !strings.Contains(errOut, "integrity") {
		t.Fatalf("expected integrity message, got %s", errOut)
	}
}

func writeSimConfig(t *testing.T, dir string) string {
	t.Helper()
	cfg := `{
	  "schema_version": 1,
	  "mode": "GATEWAY",
	  "policy_version": "test.v1",
	  "audit": {"path": "` + filepath.ToSlash(filepath.Join(dir, "audit.jsonl")) + `", "mandatory": true},
	  "gateway": {
	    "server_id": "srv-a",
	    "max_message_bytes": 1048576,
	    "max_json_depth": 32,
	    "max_in_flight_requests": 16,
	    "request_timeout_ms": 30000,
	    "shutdown_grace_ms": 3000,
	    "allowed_protocol_versions": ["2026-07-28"]
	  },
	  "execution": {"allowed_env": ["PATH"]},
	  "policy": {
	    "default_action": "DENY",
	    "rules": [{
	      "id": "allow-trusted",
	      "effect": "ALLOW",
	      "server_id": "srv-a",
	      "tool_pattern": "deploy",
	      "operation": "tools/call",
	      "require_trust": true
	    }]
	  },
	  "supply_chain": {"min_package_age_days": 90, "http_timeout_ms": 10000, "max_response_bytes": 4194304},
	  "trust": {"path": "` + filepath.ToSlash(filepath.Join(dir, "trust.json")) + `"}
	}`
	path := filepath.Join(dir, "kernveil.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLI_PolicySimulateMarksSimulationAndDeniesUntrusted(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeSimConfig(t, dir)

	code, out, _ := runCLI(t, "policy", "simulate", "--config", cfgPath,
		"--tool", "deploy", "--trust-state", "UNKNOWN", "--json")
	if code != cli.ExitOK {
		t.Fatalf("simulate failed: %d", code)
	}
	var dec map[string]any
	if err := json.Unmarshal([]byte(out), &dec); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if dec["allowed"] != false || dec["simulated"] != true {
		t.Fatalf("expected denied simulation, got %v", dec)
	}
	if dec["reason_code"] != "POLICY_TRUST_REQUIRED" {
		t.Fatalf("unexpected reason: %v", dec["reason_code"])
	}

	code, out, _ = runCLI(t, "policy", "simulate", "--config", cfgPath,
		"--tool", "deploy", "--trust-state", "TRUSTED", "--json")
	if code != cli.ExitOK {
		t.Fatalf("simulate failed: %d", code)
	}
	_ = json.Unmarshal([]byte(out), &dec)
	if dec["allowed"] != true || dec["simulated"] != true {
		t.Fatalf("expected allowed simulation with simulated marker, got %v", dec)
	}
}
