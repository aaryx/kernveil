package cli_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/cli"
)

func resolveProvenanceFixture(t *testing.T, name string) string {
	t.Helper()
	for _, base := range []string{
		filepath.Join("..", "provenance", "testdata"),
		filepath.Join("internal", "provenance", "testdata"),
	} {
		p := filepath.Join(base, name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Fatalf("unable to locate provenance fixture %q from cwd", name)
	return ""
}

func TestCLI_Mission08ProvenanceRootLifecycleAndSigstoreVerify(t *testing.T) {
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "trustroots")
	trSrc := resolveProvenanceFixture(t, "sigstore_public_good_trusted_root.json")
	sumsSrc := resolveProvenanceFixture(t, "v0.7.0-rc.1_SHA256SUMS")
	bundleSrc := resolveProvenanceFixture(t, "v0.7.0-rc.1_SHA256SUMS.sigstore.json")

	sumsBytes, err := os.ReadFile(sumsSrc)
	if err != nil {
		t.Fatal(err)
	}
	rawDigest := sha256.Sum256(sumsBytes)
	hexDigest := "sha256:" + hex.EncodeToString(rawDigest[:])

	if code, _, errOut := runCLIWithOutput(t, "provenance", "root", "init", "--store", storeDir, "--root-id", "pg-v1", "--file", trSrc, "--ttl-hours", "720", "--json"); code != cli.ExitOK {
		t.Fatalf("provenance root init failed: %d (%s)", code, errOut)
	}
	if code, out, errOut := runCLIWithOutput(t, "provenance", "root", "status", "--store", storeDir, "--json"); code != cli.ExitOK || !strings.Contains(out, `"active_root_id": "pg-v1"`) {
		t.Fatalf("provenance root status failed: %d out=%s err=%s", code, out, errOut)
	}

	// Positive CLI verification against real Sigstore OIDC bundle & pinned TrustRootStore.
	if code, out, errOut := runCLIWithOutput(t, "provenance", "verify",
		"--envelope", bundleSrc,
		"--digest", hexDigest,
		"--sigstore-root", storeDir,
		"--oidc-issuer", "https://token.actions.githubusercontent.com",
		"--cert-san", "https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1",
		"--source-repo", "https://github.com/aaryx/kernveil",
		"--require-github-hosted",
		"--json",
	); code != cli.ExitOK || !strings.Contains(out, `"verified": true`) {
		t.Fatalf("provenance verify rooted failed: %d out=%s err=%s", code, out, errOut)
	}

	// Update -> version rollback fails -> revoke -> verify fails closed!
	trBytes, _ := os.ReadFile(trSrc)
	trSum := sha256.Sum256(trBytes)
	trHex := hex.EncodeToString(trSum[:])
	if code, _, errOut := runCLIWithOutput(t, "provenance", "root", "update", "--store", storeDir, "--root-id", "pg-v2", "--version", "2", "--file", trSrc, "--sha256", trHex, "--json"); code != cli.ExitOK {
		t.Fatalf("provenance root update v2 failed: %d (%s)", code, errOut)
	}
	if code, _, _ := runCLIWithOutput(t, "provenance", "root", "update", "--store", storeDir, "--root-id", "pg-rollback", "--version", "2", "--file", trSrc); code != cli.ExitIntegrityFailed {
		t.Fatalf("expected rollback failure exit 4, got %d", code)
	}
	if code, _, errOut := runCLIWithOutput(t, "provenance", "root", "revoke", "--store", storeDir, "--root-id", "pg-v2", "--json"); code != cli.ExitOK {
		t.Fatalf("provenance root revoke failed: %d (%s)", code, errOut)
	}
	if code, _, _ := runCLIWithOutput(t, "provenance", "verify",
		"--envelope", bundleSrc,
		"--digest", hexDigest,
		"--sigstore-root", storeDir,
		"--oidc-issuer", "https://token.actions.githubusercontent.com",
		"--cert-san", "https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1",
	); code != cli.ExitPolicyDenied {
		t.Fatalf("expected fail-closed ExitPolicyDenied after root revocation, got %d", code)
	}
}
