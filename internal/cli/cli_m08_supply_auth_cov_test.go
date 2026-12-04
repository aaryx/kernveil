package cli_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestCLI_Mission08_DependencyArtifactCapabilityAndAuditPlain(t *testing.T) {
	dir := t.TempDir()

	// 1. Dependency graph/scan plain + JSON paths.
	lockPath := filepath.Join(dir, "package-lock.json")
	_ = os.WriteFile(lockPath, []byte(`{
		"name":"demo",
		"lockfileVersion":3,
		"packages":{
			"": {"name":"demo","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}},
			"node_modules/left-pad": {"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}
		}
	}`), 0o600)
	if code, out, errOut := runCLIWithOutput(t, "dependency", "graph", "--lockfile", lockPath); code != cli.ExitOK || !strings.Contains(out, "Format:") {
		t.Fatalf("dependency graph plain failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := runCLIWithOutput(t, "dependency", "scan", "--lockfile", lockPath); code != cli.ExitOK {
		t.Fatalf("dependency scan plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "dependency", "bogus"); code != cli.ExitUsageOrConfig {
		t.Fatalf("dependency bogus expected exit 2, got %d", code)
	}

	// 2. Artifact verify/store plain + tampered + missing --store.
	artFile := filepath.Join(dir, "artifact.bin")
	artBytes := []byte("kernveil-cli-artifact-test-bytes")
	_ = os.WriteFile(artFile, artBytes, 0o600)
	sum := sha256.Sum256(artBytes)
	hexDigest := hex.EncodeToString(sum[:])

	if code, out, _ := runCLIWithOutput(t, "artifact", "verify", "--file", artFile, "--sha256", hexDigest); code != cli.ExitOK || !strings.Contains(out, "VERIFIED:") {
		t.Fatalf("artifact verify plain failed: %d (%s)", code, out)
	}
	if code, _, _ := runCLIWithOutput(t, "artifact", "store", "--file", artFile, "--sha256", hexDigest); code != cli.ExitUsageOrConfig {
		t.Fatalf("artifact store without --store expected exit 2, got %d", code)
	}
	artStoreDir := filepath.Join(dir, "art-store")
	if code, out, _ := runCLIWithOutput(t, "artifact", "store", "--file", artFile, "--sha256", hexDigest, "--store", artStoreDir); code != cli.ExitOK || !strings.Contains(out, "Stored:") {
		t.Fatalf("artifact store plain failed: %d (%s)", code, out)
	}
	if code, _, _ := runCLIWithOutput(t, "artifact", "verify", "--file", artFile, "--sha256", strings.Repeat("0", 64)); code != cli.ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on wrong sha256, got %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "artifact", "bogus"); code != cli.ExitUsageOrConfig {
		t.Fatalf("artifact bogus expected exit 2, got %d", code)
	}

	// 3. Capability inspect/verify/revoke & approval plain outputs.
	idDir := filepath.Join(dir, "id")
	appDir := filepath.Join(dir, "app")
	if code := runCLIForCov(t, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-main", "--json"); code != cli.ExitOK {
		t.Fatalf("identity init failed: %d", code)
	}
	kr, err := keyring.Open(idDir)
	if err != nil {
		t.Fatal(err)
	}
	appStore, err := approval.Open(appDir, approval.DefaultMaxPending)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	req, err := appStore.CreateRequest(approval.CreateInput{
		Principal:     "agent-cli",
		SessionID:     "kvs-clicap",
		Domain:        identity.DomainMCP,
		TargetSummary: "srv/read",
		Action: capabilitytoken.ActionSpec{
			Domain:       identity.DomainMCP,
			SessionID:    "kvs-clicap",
			PolicyDigest: "sha256:p1",
			ServerID:     "srv",
			ToolName:     "read",
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLIWithOutput(t, "approval", "list", "--approval-dir", appDir); code != cli.ExitOK {
		t.Fatalf("approval list plain failed: %d", code)
	}
	tokPath := filepath.Join(dir, "tok.json")
	codeApp, approveOut, errOut := runCLIWithOutput(t, "approval", "approve", "--approval-dir", appDir, "--identity-dir", idDir, "--issuer", "ops-main", "--approver", "reviewer", "--id", req.RequestID, "--out-token", tokPath, "--json")
	if codeApp != cli.ExitOK {
		t.Fatalf("approval approve failed: %d (%s / %s)", codeApp, approveOut, errOut)
	}
	var appRes struct {
		CapabilityID string `json:"capability_id"`
	}
	if err := json.Unmarshal([]byte(approveOut), &appRes); err != nil || appRes.CapabilityID == "" {
		t.Fatalf("decode approved response failed: %v (%s / %s)", err, approveOut, errOut)
	}

	if code, out, _ := runCLIWithOutput(t, "capability", "inspect", "--file", tokPath); code != cli.ExitOK || !strings.Contains(out, appRes.CapabilityID) {
		t.Fatalf("capability inspect plain failed: %d (%s)", code, out)
	}
	if code, _, _ := runCLIWithOutput(t, "capability", "verify", "--file", tokPath, "--identity-dir", idDir, "--approval-dir", appDir, "--json"); code != cli.ExitOK {
		t.Fatalf("capability verify json failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "capability", "revoke", "--approval-dir", appDir, "--id", appRes.CapabilityID); code != cli.ExitOK {
		t.Fatalf("capability revoke plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "capability", "verify", "--file", tokPath, "--identity-dir", idDir, "--approval-dir", appDir); code != cli.ExitPolicyDenied {
		t.Fatalf("expected ExitPolicyDenied after capability revocation, got %d", code)
	}

	// 4. Audit plain list/verify/search/rotate + incident inspect/timeline plain.
	auditPath := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(t.Context(), audit.EventInput{SessionID: "kvs-clicap", ActionCategory: "mcp_tool_call", TargetIdentity: "read", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded})
	_ = j.Close()
	_ = kr

	if code, _, _ := runCLIWithOutput(t, "audit", "list", "--audit", auditPath); code != cli.ExitOK {
		t.Fatalf("audit list plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "audit", "verify", "--audit", auditPath); code != cli.ExitOK {
		t.Fatalf("audit verify plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "audit", "search", "--audit", auditPath, "--session", "kvs-clicap"); code != cli.ExitOK {
		t.Fatalf("audit search plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "audit", "rotate", "--audit", auditPath); code != cli.ExitOK {
		t.Fatalf("audit rotate plain failed: %d", code)
	}
	if code, _, _ := runCLIWithOutput(t, "incident", "timeline", "--audit", auditPath, "--session", "kvs-clicap"); code != cli.ExitOK {
		t.Fatalf("incident timeline plain failed: %d", code)
	}
}
