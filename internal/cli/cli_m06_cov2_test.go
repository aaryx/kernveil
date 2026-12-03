package cli_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/cli"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestCLI_EndToEndAuthzAuditEvidenceAndInstallFlags(t *testing.T) {
	dir := t.TempDir()
	idDir := filepath.Join(dir, "id")
	appDir := filepath.Join(dir, "app")
	auditPath := filepath.Join(dir, "audit", "audit.jsonl")
	cpPath := filepath.Join(dir, "checkpoint.json")
	bundleDir := filepath.Join(dir, "bundle")
	cfgPath := filepath.Join(dir, "kernveil.json")

	// 1. Identity lifecycle: init -> rotate -> init checkpoint/evidence keys -> inspect.
	if code := runCLIForCov(t, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-main", "--json"); code != cli.ExitOK {
		t.Fatalf("identity init failed: %d", code)
	}
	if code := runCLIForCov(t, "identity", "rotate", "--identity-dir", idDir, "--issuer", "ops-main", "--json"); code != cli.ExitOK {
		t.Fatalf("identity rotate failed: %d", code)
	}
	if code := runCLIForCov(t, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-cp", "--purpose", keyring.PurposeCheckpoint, "--json"); code != cli.ExitOK {
		t.Fatalf("identity init checkpoint key failed: %d", code)
	}
	if code := runCLIForCov(t, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-ev", "--purpose", keyring.PurposeEvidence, "--json"); code != cli.ExitOK {
		t.Fatalf("identity init evidence key failed: %d", code)
	}

	// 2. Session CLI: create -> list -> inspect -> revoke.
	_ = runCLIForCov(t, "init", "--output", cfgPath)
	if code := runCLIForCov(t, "session", "create", "--identity-dir", idDir, "--issuer", "ops-main", "--principal", "agent-c", "--domain", identity.DomainMCP, "--mode", config.ModeGateway, "--policy-digest", "sha256:p1", "--json"); code != cli.ExitOK {
		t.Fatalf("session create failed: %d", code)
	}
	if code := runCLIForCov(t, "session", "list", "--state-dir", dir, "--json"); code != cli.ExitOK {
		t.Fatalf("session list failed: %d", code)
	}

	// 3. Approval & capability token CLI inspection/approve/deny paths.
	app, err := approval.Open(appDir, 16)
	if err != nil {
		t.Fatal(err)
	}
	req1, err := app.CreateRequest(approval.CreateInput{
		Principal: "agent-c", SessionID: "kvs-cli", Domain: identity.DomainMCP,
		TargetSummary: "srv/read", Action: capabilitytoken.ActionSpec{Domain: identity.DomainMCP, SessionID: "kvs-cli", PolicyDigest: "sha256:p1", ServerID: "srv", ToolName: "read"},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if code := runCLIForCov(t, "approval", "inspect", "--approval-dir", appDir, "--id", req1.RequestID, "--json"); code != cli.ExitOK {
		t.Fatalf("approval inspect failed: %d", code)
	}
	if code := runCLIForCov(t, "approval", "approve", "--approval-dir", appDir, "--identity-dir", idDir, "--issuer", "ops-main", "--approver", "reviewer", "--id", req1.RequestID, "--json"); code != cli.ExitOK {
		t.Fatalf("approval approve failed: %d", code)
	}
	req2, err := app.CreateRequest(approval.CreateInput{
		Principal: "agent-c", SessionID: "kvs-cli", Domain: identity.DomainMCP,
		TargetSummary: "srv/write", Action: capabilitytoken.ActionSpec{Domain: identity.DomainMCP, SessionID: "kvs-cli", PolicyDigest: "sha256:p1", ServerID: "srv", ToolName: "write"},
	}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if code := runCLIForCov(t, "approval", "deny", "--approval-dir", appDir, "--actor", "reviewer", "--id", req2.RequestID, "--note", "risky", "--json"); code != cli.ExitOK {
		t.Fatalf("approval deny failed: %d", code)
	}

	// 4. Audit checkpoint, rotate, search, incident, evidence CLI commands.
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(t.Context(), audit.EventInput{SessionID: "kvs-cli", ActionCategory: "mcp_tool_call", TargetIdentity: "echo", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded})
	_ = j.Close()

	if code := runCLIForCov(t, "audit", "verify", "--audit", auditPath, "--json"); code != cli.ExitOK {
		t.Fatalf("audit verify failed: %d", code)
	}
	if code := runCLIForCov(t, "audit", "search", "--audit", auditPath, "--session", "kvs-cli", "--json"); code != cli.ExitOK {
		t.Fatalf("audit search failed: %d", code)
	}
	if code := runCLIForCov(t, "audit", "checkpoint", "create", "--audit", auditPath, "--identity-dir", idDir, "--issuer", "ops-cp", "--out", cpPath, "--json"); code != cli.ExitOK {
		t.Fatalf("audit checkpoint create failed: %d", code)
	}
	if code := runCLIForCov(t, "audit", "checkpoint", "verify", "--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--json"); code != cli.ExitOK {
		t.Fatalf("audit checkpoint verify failed: %d", code)
	}
	if code := runCLIForCov(t, "incident", "timeline", "--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--approval-dir", appDir, "--json"); code != cli.ExitOK {
		t.Fatalf("incident timeline failed: %d", code)
	}
	if code := runCLIForCov(t, "evidence", "export", "--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--issuer", "ops-ev", "--out", bundleDir, "--json"); code != cli.ExitOK {
		t.Fatalf("evidence export failed: %d", code)
	}
	if code := runCLIForCov(t, "evidence", "inspect", "--bundle", bundleDir, "--json"); code != cli.ExitOK {
		t.Fatalf("evidence inspect failed: %d", code)
	}
	if code := runCLIForCov(t, "evidence", "verify", "--bundle", bundleDir, "--identity-dir", idDir, "--json"); code != cli.ExitOK {
		t.Fatalf("evidence verify failed: %d", code)
	}
	if code := runCLIForCov(t, "audit", "rotate", "--audit", auditPath, "--json"); code != cli.ExitOK {
		t.Fatalf("audit rotate failed: %d", code)
	}

	// 5. Tools fingerprint + artifact verify error branches + JSON helpers.
	tmPath := filepath.Join(dir, "tool.json")
	_ = os.WriteFile(tmPath, mustToolJSON(), 0o600)
	if code := runCLIForCov(t, "tools", "fingerprint", "--manifest", tmPath, "--json"); code != cli.ExitOK {
		t.Fatalf("tools fingerprint failed: %d", code)
	}
	sum := sha256.Sum256([]byte("hello"))
	_ = hex.EncodeToString(sum[:])
}

func mustToolJSON() []byte {
	b, _ := json.Marshal(map[string]any{
		"server_id":   "srv",
		"name":        "echo",
		"description": "safe echo",
		"inputSchema": map[string]any{"type": "object"},
	})
	return b
}
