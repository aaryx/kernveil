package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resolveCLIFixture(t *testing.T, name string) string {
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

func TestCLI_M081_ProvenanceRootAndPackageVerifyFullFlags(t *testing.T) {
	tmp := t.TempDir()

	// 1. provenance root usage & error branches.
	if code, _, _ := runCLIWithIO([]string{"provenance", "root"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty provenance root, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "init"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty root init, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "init", "--store", filepath.Join(tmp, "tr"), "--root-id", "r1", "--file", filepath.Join(tmp, "missing.json")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing root file, got %d", code)
	}
	// Bad file corrupt root.
	badRoot := filepath.Join(tmp, "badroot.json")
	_ = os.WriteFile(badRoot, []byte("{bad"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "init", "--store", filepath.Join(tmp, "tr1"), "--root-id", "r1", "--file", badRoot}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on invalid root JSON, got %d", code)
	}
	// Blocker file as store dir -> ExitIntegrityFailed.
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "init", "--store", badRoot, "--root-id", "r1", "--file", badRoot}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on file-as-store, got %d", code)
	}

	// Real trusted_root init + JSON + update error branches + revoke/status.
	realRootPath := resolveCLIFixture(t, "sigstore_public_good_trusted_root.json")
	trStore := filepath.Join(tmp, "tr-real")
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "init", "--store", trStore, "--root-id", "r1", "--file", realRootPath, "--json"}); code != ExitOK {
		t.Fatalf("expected ExitOK initializing real trust root, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "update"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty root update, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "update", "--store", trStore, "--root-id", "r2", "--version", "2", "--file", filepath.Join(tmp, "missing.json")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing update root file, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "update", "--store", trStore, "--root-id", "r2", "--version", "2", "--file", realRootPath, "--expires-at", "not-rfc3339"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad --expires-at, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "revoke", "--store", trStore, "--root-id", "r1", "--json"}); code != ExitOK {
		t.Fatalf("expected ExitOK revoking root, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "retire", "--store", trStore, "--root-id", "r1"}); code != ExitOK {
		t.Fatalf("expected ExitOK retiring root, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "status", "--store", trStore, "--json"}); code != ExitOK {
		t.Fatalf("expected ExitOK root status, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"provenance", "root", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown root cmd, got %d", code)
	}

	// 2. package verify with --sigstore-root, --trusted-key, --provenance, --audit against local npm server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "demo-pkg",
			"time": map[string]string{
				"created": "2020-01-01T00:00:00Z",
				"1.0.0":   "2020-01-02T00:00:00Z",
			},
			"versions": map[string]any{
				"1.0.0": map[string]any{
					"name":    "demo-pkg",
					"version": "1.0.0",
					"dist": map[string]any{
						"tarball":   "https://registry.npmjs.org/demo-pkg/-/demo-pkg-1.0.0.tgz",
						"integrity": "sha512-" + strings.Repeat("AA", 43) + "=",
					},
				},
			},
		})
	}))
	defer srv.Close()

	// Invalid --sigstore-root blocker file.
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", "npm", "--name", "demo-pkg", "--version", "1.0.0", "--registry-url", srv.URL, "--allow-insecure-registry", "--sigstore-root", badRoot}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on invalid --sigstore-root, got %d", code)
	}
	// Missing --provenance file.
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", "npm", "--name", "demo-pkg", "--version", "1.0.0", "--registry-url", srv.URL, "--allow-insecure-registry", "--provenance", filepath.Join(tmp, "missing-env.json")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing --provenance, got %d", code)
	}
	// Bad --trusted-key format.
	envFile := filepath.Join(tmp, "env.json")
	_ = os.WriteFile(envFile, []byte(`{"payloadType":"a","payload":"e30=","signatures":[]}`), 0o600)
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", "npm", "--name", "demo-pkg", "--version", "1.0.0", "--registry-url", srv.URL, "--allow-insecure-registry", "--provenance", envFile, "--trusted-key", "no-equals"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on malformed --trusted-key, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", "npm", "--name", "demo-pkg", "--version", "1.0.0", "--registry-url", srv.URL, "--allow-insecure-registry", "--provenance", envFile, "--trusted-key", "k1=nothex"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on non-hex --trusted-key, got %d", code)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	auditPath := filepath.Join(tmp, "pkg-audit.jsonl")
	code, out, _ := runCLIWithIO([]string{
		"package", "verify", "--registry", "npm", "--name", "demo-pkg", "--version", "1.0.0",
		"--registry-url", srv.URL, "--allow-insecure-registry",
		"--sigstore-root", trStore, "--provenance", envFile, "--trusted-key", "k1=" + hex.EncodeToString(pub),
		"--audit", auditPath, "--json",
	})
	if code != ExitPolicyDenied || !strings.Contains(out, `"policy_digest"`) {
		t.Fatalf("expected ExitPolicyDenied with policy_digest JSON on unsigned envelope, got code=%d out=%q", code, out)
	}
}
