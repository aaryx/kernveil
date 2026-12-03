package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/cli"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func execCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), args, cli.IO{
		Stdin:  strings.NewReader(stdin),
		Stdout: &out,
		Stderr: &errBuf,
	})
	return code, out.String(), errBuf.String()
}

func TestCLI_IdentityCapabilityApprovalSessionAndVersion(t *testing.T) {
	code, out, errOut := execCLI(t, "", "version", "--json")
	if code != cli.ExitOK || !strings.Contains(out, "0.4.0-mission04") {
		t.Fatalf("expected 0.4.0-mission04 in version --json, got code=%d out=%s err=%s", code, out, errOut)
	}

	tmp := t.TempDir()
	idDir := filepath.Join(tmp, "identity")
	appDir := filepath.Join(tmp, "approvals")

	// 1. identity init & inspect
	code, out, errOut = execCLI(t, "", "identity", "init", "--identity-dir", idDir, "--issuer", "ops-team", "--json")
	if code != cli.ExitOK {
		t.Fatalf("identity init failed: %d %s %s", code, out, errOut)
	}
	var initResp struct {
		Initialized bool                    `json:"initialized"`
		Key         keyring.PublicKeyRecord `json:"key"`
	}
	if err := json.Unmarshal([]byte(out), &initResp); err != nil || !initResp.Initialized || initResp.Key.KeyID == "" {
		t.Fatalf("unexpected identity init JSON: %s (%v)", out, err)
	}
	// Private key bytes must never be leaked on stdout/stderr.
	if strings.Contains(out, "seed_b64") || strings.Contains(errOut, "seed_b64") {
		t.Fatalf("identity init output leaked private seed field")
	}

	code, out, _ = execCLI(t, "", "identity", "inspect", "--identity-dir", idDir, "--key-id", initResp.Key.KeyID, "--json")
	if code != cli.ExitOK || !strings.Contains(out, initResp.Key.KeyID) {
		t.Fatalf("identity inspect failed: %d %s", code, out)
	}

	// 2. session create & revoke
	code, out, errOut = execCLI(t, "", "session", "create", "--identity-dir", idDir, "--issuer", "ops-team",
		"--principal", "agent-cli", "--domain", identity.DomainMCP, "--policy-digest", "sha256:pol-cli", "--json")
	if code != cli.ExitOK {
		t.Fatalf("session create failed: %d %s %s", code, out, errOut)
	}
	var sessRec identity.SessionIdentity
	if err := json.Unmarshal([]byte(out), &sessRec); err != nil || !strings.HasPrefix(sessRec.SessionID, "kvs-") {
		t.Fatalf("unexpected session create JSON: %s (%v)", out, err)
	}

	// 3. Create pending approval via store, list/inspect redacted, approve -> out-token, inspect capability, verify, revoke.
	appStore, err := approval.Open(appDir, 16)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	created, err := appStore.CreateRequest(approval.CreateInput{
		Principal:     "agent-cli",
		SessionID:     sessRec.SessionID,
		Domain:        identity.DomainMCP,
		TargetSummary: "srv/write_file",
		Action: capabilitytoken.ActionSpec{
			Domain:       identity.DomainMCP,
			SessionID:    sessRec.SessionID,
			PolicyDigest: "sha256:pol-cli",
			ServerID:     "srv",
			ToolName:     "write_file",
			Args:         map[string]any{"path": "./workspace/hello.txt"},
		},
		TTL: 10 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	code, out, _ = execCLI(t, "", "approval", "list", "--approval-dir", appDir, "--status", "PENDING", "--json")
	if code != cli.ExitOK || !strings.Contains(out, created.RequestID) {
		t.Fatalf("approval list failed: %d %s", code, out)
	}

	code, out, _ = execCLI(t, "", "approval", "inspect", "--approval-dir", appDir, "--id", created.RequestID, "--json")
	if code != cli.ExitOK || !strings.Contains(out, created.RequestID) {
		t.Fatalf("approval inspect failed: %d %s", code, out)
	}

	// Self-approval via CLI must fail with ExitPolicyDenied.
	code, _, _ = execCLI(t, "", "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir,
		"--issuer", "ops-team", "--id", created.RequestID, "--approver", "agent-cli")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("expected self-approval denied exit 3, got %d", code)
	}

	// Valid operator approval writing token to file (never stdout signature).
	tokFile := filepath.Join(tmp, "cap.json")
	code, out, errOut = execCLI(t, "", "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir,
		"--issuer", "ops-team", "--id", created.RequestID, "--approver", "human-reviewer", "--out-token", tokFile, "--json")
	if code != cli.ExitOK {
		t.Fatalf("approval approve failed: %d %s %s", code, out, errOut)
	}
	if strings.Contains(out, "signature_b64") && !strings.Contains(out, `"signature_b64": ""`) {
		t.Fatalf("expected approval approve JSON stdout to omit/redact raw signature bytes: %s", out)
	}

	// capability inspect redacts signature_b64; capability verify checks signature + revocations.
	code, out, _ = execCLI(t, "", "capability", "inspect", "--file", tokFile, "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"signature_b64": "[REDACTED]"`) {
		t.Fatalf("capability inspect failed or failed to redact signature: %d %s", code, out)
	}
	code, out, errOut = execCLI(t, "", "capability", "verify", "--file", tokFile, "--identity-dir", idDir,
		"--approval-dir", appDir, "--session", sessRec.SessionID, "--policy-digest", "sha256:pol-cli", "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"valid": true`) {
		t.Fatalf("capability verify failed: %d %s %s", code, out, errOut)
	}

	// Revoke capability -> verify fails with ExitPolicyDenied.
	var capInsp capabilitytoken.Token
	_ = json.Unmarshal([]byte(out), &capInsp)
	var verResp struct {
		CapabilityID string `json:"capability_id"`
	}
	_ = json.Unmarshal([]byte(out), &verResp)
	code, _, errOut = execCLI(t, "", "capability", "revoke", "--approval-dir", appDir, "--id", verResp.CapabilityID, "--json")
	if code != cli.ExitOK {
		t.Fatalf("capability revoke failed: %d %s", code, errOut)
	}
	code, out, _ = execCLI(t, "", "capability", "verify", "--file", tokFile, "--identity-dir", idDir, "--approval-dir", appDir, "--json")
	if code != cli.ExitPolicyDenied || !strings.Contains(out, `"valid": false`) {
		t.Fatalf("expected revoked capability verify to fail with ExitPolicyDenied, got %d %s", code, out)
	}

	// Rotate + revoke key & session revoke.
	code, out, errOut = execCLI(t, "", "identity", "rotate", "--identity-dir", idDir, "--issuer", "ops-team", "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"new_key"`) {
		t.Fatalf("identity rotate failed: %d %s %s", code, out, errOut)
	}
	code, _, errOut = execCLI(t, "", "session", "revoke", "--identity-dir", idDir, "--approval-dir", appDir, "--id", sessRec.SessionID, "--json")
	if code != cli.ExitOK {
		t.Fatalf("session revoke failed: %d %s", code, errOut)
	}

	// Policy explain on REQUIRE_APPROVAL must remain fail-closed (Allowed=false, RequiresApproval=true).
	cfg := config.DefaultConfig()
	cfg.Policy.Rules = []config.RuleConfig{{
		ID:          "app-rule",
		Effect:      config.ActionRequireApproval,
		ServerID:    "default-mcp",
		ToolPattern: "deploy_*",
		Operation:   "tools/call",
	}}
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	cfgFile := filepath.Join(tmp, "kernveil.json")
	if err := os.WriteFile(cfgFile, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = execCLI(t, "", "policy", "explain", "--config", cfgFile, "--tool", "deploy_prod", "--json")
	if code != cli.ExitOK || !strings.Contains(out, `"requires_approval": true`) || !strings.Contains(out, `"allowed": false`) {
		t.Fatalf("policy explain REQUIRE_APPROVAL unexpected: code=%d out=%s err=%s", code, out, errOut)
	}
}
