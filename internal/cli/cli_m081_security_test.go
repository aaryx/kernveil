package cli_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/provenance"
)

func TestCLI_Mission081_InstallPlanEnforcesRequireProvenanceAndDenylist(t *testing.T) {
	dir := t.TempDir()
	wheel := []byte("verified wheel payload")
	sum := sha256.Sum256(wheel)
	hexSum := hex.EncodeToString(sum[:])

	wheelFile := filepath.Join(dir, "demo_pkg-1.0.0-py3-none-any.whl")
	if err := os.WriteFile(wheelFile, wheel, 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(dir, "store")
	if code, _, errOut := runCLIWithOutput(t, "artifact", "store", "--file", wheelFile, "--sha256", hexSum, "--store", storeDir, "--json"); code != cli.ExitOK {
		t.Fatalf("artifact store failed: %d (%s)", code, errOut)
	}

	reqPath := filepath.Join(dir, "requirements.txt")
	if err := os.WriteFile(reqPath, []byte("demo-pkg==1.0.0 --hash=sha256:"+hexSum+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Policy requiring provenance MUST reject install plan when --provenance is omitted.
	polProvPath := filepath.Join(dir, "policy-prov.json")
	polProv := `{
		"schema_version": 1, "policy_version": "prov.v1",
		"ecosystems": ["pypi","npm"], "registries": ["pypi","npm"],
		"registry_hosts": ["pypi.org","files.pythonhosted.org"],
		"allowed_sources": ["REGISTRY"], "require_artifact_digest": true,
		"require_provenance": true, "require_complete_closure": true,
		"max_dependency_depth": 16, "max_dependency_count": 100
	}`
	if err := os.WriteFile(polProvPath, []byte(polProv), 0o600); err != nil {
		t.Fatal(err)
	}
	planOut := filepath.Join(dir, "plan.json")
	if code, _, errOut := runCLIWithOutput(t, "install", "plan",
		"--ecosystem", "pypi", "--requirements", reqPath, "--target-dir", dir,
		"--store", storeDir, "--policy", polProvPath, "--output", planOut, "--json"); code != cli.ExitPolicyDenied || !strings.Contains(errOut, "PROVENANCE_REQUIRED") {
		t.Fatalf("expected ExitPolicyDenied (PROVENANCE_REQUIRED), got code=%d err=%s", code, errOut)
	}

	// Sign a valid DSSE SLSA v1 provenance envelope for wheel digest and verify install plan + strict verify succeed!
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stmtBytes, _ := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []map[string]any{{"name": "demo_pkg.whl", "digest": map[string]string{"sha256": hexSum}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"externalParameters": map[string]any{"source": "https://github.com/aaryx/demo-pkg"},
			},
			"runDetails": map[string]any{"builder": map[string]any{"id": "https://github.com/actions/runner"}},
		},
	})
	pae := fmt.Sprintf("DSSEv1 28 application/vnd.in-toto+json %d %s", len(stmtBytes), string(stmtBytes))
	sig := ed25519.Sign(priv, []byte(pae))
	envBytes, _ := json.Marshal(map[string]any{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(stmtBytes),
		"signatures":  []map[string]string{{"keyid": "relkey", "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	envFile := filepath.Join(dir, "prov.dsse.json")
	if err := os.WriteFile(envFile, envBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if code, out, errOut := runCLIWithOutput(t, "install", "plan",
		"--ecosystem", "pypi", "--requirements", reqPath, "--target-dir", dir,
		"--store", storeDir, "--policy", polProvPath,
		"--provenance", envFile, "--trusted-key", "relkey="+hex.EncodeToString(pub),
		"--source-repo", "https://github.com/aaryx/demo-pkg",
		"--output", planOut, "--json"); code != cli.ExitOK || !strings.Contains(out, `"provenance_status": "PROVENANCE_VERIFIED_TRUSTED_SIGNER"`) {
		t.Fatalf("expected install plan with verified provenance to succeed: code=%d out=%s err=%s", code, out, errOut)
	}

	if code, _, errOut := runCLIWithOutput(t, "install", "verify", "--plan", planOut, "--policy", polProvPath, "--strict", "--json"); code != cli.ExitOK {
		t.Fatalf("install verify --strict failed: %d (%s)", code, errOut)
	}

	// Denylisted package MUST be rejected during install plan.
	polDenyPath := filepath.Join(dir, "policy-deny.json")
	polDeny := strings.Replace(polProv, `"require_provenance": true`, `"require_provenance": false, "package_denylist": ["pypi:demo-pkg"]`, 1)
	if err := os.WriteFile(polDenyPath, []byte(polDeny), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLIWithOutput(t, "install", "plan",
		"--ecosystem", "pypi", "--requirements", reqPath, "--target-dir", dir,
		"--store", storeDir, "--policy", polDenyPath, "--output", filepath.Join(dir, "plan2.json")); code != cli.ExitPolicyDenied || !strings.Contains(errOut, "PACKAGE_DENIED") {
		t.Fatalf("expected ExitPolicyDenied (PACKAGE_DENIED), got code=%d err=%s", code, errOut)
	}
}

func TestCLI_Mission081_ProvenanceRootSignedUpdateCLI(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "trustroots")
	trSrc := resolveProvenanceFixture(t, "sigstore_public_good_trusted_root.json")
	trRaw, err := os.ReadFile(trSrc)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	if code, _, errOut := runCLIWithOutput(t, "provenance", "root", "init",
		"--store", storeDir, "--root-id", "pg-v1", "--file", trSrc,
		"--updater-pubkey", hex.EncodeToString(pub), "--json"); code != cli.ExitOK {
		t.Fatalf("root init with updater-pubkey failed: %d (%s)", code, errOut)
	}

	// Unsigned update must fail with ExitPolicyDenied (3).
	if code, _, _ := runCLIWithOutput(t, "provenance", "root", "update",
		"--store", storeDir, "--root-id", "pg-v2-unauth", "--version", "2", "--file", trSrc); code != cli.ExitPolicyDenied {
		t.Fatalf("expected ExitPolicyDenied (3) for unsigned update, got %d", code)
	}

	// Signed update with exact --expires-at succeeds.
	expAt := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	sigHex, err := provenance.SignRootUpdate(priv, "sigstore-public-good", "pg-v2", 2, trRaw, expAt)
	if err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runCLIWithOutput(t, "provenance", "root", "update",
		"--store", storeDir, "--root-id", "pg-v2", "--version", "2", "--file", trSrc,
		"--expires-at", expAt.Format(time.RFC3339Nano), "--update-sig", sigHex, "--json"); code != cli.ExitOK || !strings.Contains(out, `"root_id": "pg-v2"`) {
		t.Fatalf("signed root update failed: code=%d out=%s err=%s", code, out, errOut)
	}
}
