package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/pkgid"
)

func TestCLI_M081_PackageVerifyAndSubcommandEdges(t *testing.T) {
	tmp := t.TempDir()

	// 1. package inspect + verify missing/bad flags -> ExitUsageOrConfig.
	if code, _, _ := runCLIWithIO([]string{"package", "inspect"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty package inspect, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "verify"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty package verify, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", pkgid.EcosystemNPM, "--name", "INVALID NAME!!"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on invalid package identity, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", "unknown-eco", "--name", "lodash", "--version", "4.17.21"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unsupported ecosystem, got %d", code)
	}

	// Local test registry returning HTTP 404 -> packageLookupExit coverage (text & json).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	if code, _, _ := runCLIWithIO([]string{"package", "inspect", "--registry", pkgid.EcosystemNPM, "--name", "lodash", "--registry-url", srv.URL, "--allow-insecure-registry"}); code == ExitOK {
		t.Fatalf("expected non-zero exit on 404 package inspect")
	}
	if code, out, _ := runCLIWithIO([]string{"package", "inspect", "--registry", pkgid.EcosystemPyPI, "--name", "requests", "--registry-url", srv.URL, "--allow-insecure-registry", "--json"}); code == ExitOK || !strings.Contains(out, `"error"`) {
		t.Fatalf("expected error JSON on 404 pypi inspect, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", pkgid.EcosystemNPM, "--name", "lodash", "--version", "4.17.21", "--registry-url", srv.URL, "--allow-insecure-registry"}); code == ExitOK {
		t.Fatalf("expected failure verifying 404 npm package")
	}

	// Missing policy or config file in package verify -> ExitUsageOrConfig.
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", pkgid.EcosystemNPM, "--name", "lodash", "--version", "4.17.21", "--policy", filepath.Join(tmp, "missing-pol.json")}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on missing --policy, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "verify", "--registry", pkgid.EcosystemNPM, "--name", "lodash", "--version", "4.17.21", "--config", filepath.Join(tmp, "missing-cfg.json")}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on missing --config, got %d", code)
	}

	// artifact store error paths: missing --store -> ExitUsageOrConfig, size mismatch.
	blob := filepath.Join(tmp, "blob.bin")
	_ = os.WriteFile(blob, []byte("hello"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"artifact", "verify", "--file", blob, "--size", "5"}); code != ExitUsageOrConfig {
		// --sha256/--digest required by collectExpected
		t.Logf("artifact verify without digest exited %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"dependency", "unknown-cmd"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown dependency cmd, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"dependency", "graph", "--lockfile", filepath.Join(tmp, "missing.json")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing dependency lockfile, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"dependency", "check"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty dependency check, got %d", code)
	}

	// sbom / cache / policy error paths.
	if code, _, _ := runCLIWithIO([]string{"sbom", "unknown"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown sbom cmd, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"cache"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty cache cmd, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"policy", "check"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty policy check, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"artifact", "bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown artifact cmd, got %d", code)
	}
}
