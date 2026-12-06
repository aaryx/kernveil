package cli_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/cache"
	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/provenance"
	"github.com/aaryx/kernveil/internal/supplypolicy"
	"github.com/aaryx/kernveil/internal/tooltrust"
)

func TestCLI_M081_SupplySBOMCacheToolsTrustTextAndFailures(t *testing.T) {
	tmp := t.TempDir()

	// 1. version, doctor (text + invalid config), init (text + existing refuse).
	out, _ := mustCLI(t, cli.ExitOK, "version")
	if !strings.Contains(out, "GATEWAY (default)") {
		t.Fatalf("unexpected version text: %q", out)
	}
	cfgPath := filepath.Join(tmp, "kernveil.json")
	mustCLI(t, cli.ExitOK, "init", "--output", cfgPath)
	mustCLI(t, cli.ExitUsageOrConfig, "init", "--output", cfgPath)
	if out, _ := mustCLI(t, cli.ExitOK, "doctor", "--config", cfgPath); !strings.Contains(out, "Config status: valid") {
		t.Fatalf("unexpected doctor text: %q", out)
	}
	badCfg := filepath.Join(tmp, "badcfg.json")
	_ = os.WriteFile(badCfg, []byte(`{"unknown":true}`), 0o600)
	mustCLI(t, cli.ExitUsageOrConfig, "doctor", "--config", badCfg, "--json")
	mustCLI(t, cli.ExitUsageOrConfig, "doctor", "--config", badCfg)

	// 2. policy simulate text mode & bad args.
	if out, _ := mustCLI(t, cli.ExitOK, "policy", "simulate", "--config", cfgPath, "--tool", "demo_tool", "--trust-state", "UNKNOWN"); !strings.Contains(out, "SIMULATED") {
		t.Fatalf("unexpected simulate text: %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "policy", "simulate", "--config", cfgPath, "--tool", "demo", "--args", "{bad")
	mustCLI(t, cli.ExitUsageOrConfig, "policy", "simulate", "--config", badCfg, "--tool", "demo")

	// 3. dependency scan (requirements) denied policy & missing input text/errors.
	reqPath := filepath.Join(tmp, "requirements.txt")
	digest256 := strings.Repeat("a", 64)
	_ = os.WriteFile(reqPath, []byte("evil-pkg==1.0.0 --hash=sha256:"+digest256+"\n"), 0o600)
	denyPol := filepath.Join(tmp, "supply-pol.json")
	dp := supplypolicy.DefaultPolicy()
	dp.PolicyVersion = "m081"
	dp.PackageDenylist = []string{"pypi:evil-pkg"}
	dp.RequireCompleteClosure = false
	dpBytes, _ := json.Marshal(dp)
	_ = os.WriteFile(denyPol, dpBytes, 0o600)
	if out, _ := mustCLI(t, cli.ExitPolicyDenied, "dependency", "scan", "--requirements", reqPath, "--policy", denyPol); !strings.Contains(out, "Decision: DENY") {
		t.Fatalf("expected DENY text output, got %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "dependency", "scan", "--lockfile", reqPath, "--requirements", reqPath)
	mustCLI(t, cli.ExitUsageOrConfig, "dependency", "bogus")
	mustCLI(t, cli.ExitRuntimeError, "dependency", "graph", "--lockfile", tmp)

	// 4. artifact verify & store text + corrupt/missing store errors.
	artBytes := []byte("kernveil-artifact-payload")
	sum256 := sha256.Sum256(artBytes)
	sum512 := sha512.Sum512(artBytes)
	sri512 := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])
	artPath := filepath.Join(tmp, "pkg.tgz")
	_ = os.WriteFile(artPath, artBytes, 0o600)
	artStore := filepath.Join(tmp, "art-store")

	if out, _ := mustCLI(t, cli.ExitOK, "artifact", "store", "--file", artPath, "--sri", sri512, "--size", "25", "--store", artStore); !strings.Contains(out, "VERIFIED:") || !strings.Contains(out, "Stored: sha512:") {
		t.Fatalf("unexpected artifact store text: %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "artifact", "store", "--file", artPath, "--sha256", hex.EncodeToString(sum256[:]))
	mustCLI(t, cli.ExitIntegrityFailed, "artifact", "verify", "--file", artPath, "--sha256", strings.Repeat("0", 64))
	mustCLI(t, cli.ExitIntegrityFailed, "artifact", "verify", "--file", artPath, "--sha256", strings.Repeat("0", 64), "--json")
	mustCLI(t, cli.ExitUsageOrConfig, "artifact", "unknown")

	// 5. provenance root status/revoke/retire text & errors + provenance verify text errors.
	trStore := filepath.Join(tmp, "tr-store")
	fakeRoot := filepath.Join(tmp, "trusted_root.json")
	_ = os.WriteFile(fakeRoot, []byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`), 0o600)
	mustCLI(t, cli.ExitOK, "provenance", "root", "init", "--store", trStore, "--root-id", "r1", "--file", fakeRoot)
	mustCLI(t, cli.ExitOK, "provenance", "root", "update", "--store", trStore, "--root-id", "r2", "--version", "2", "--file", fakeRoot, "--expires-at", "2027-01-01T00:00:00Z")
	if out, _ := mustCLI(t, cli.ExitOK, "provenance", "root", "status", "--store", trStore); !strings.Contains(out, "ActiveRoot: r2") {
		t.Fatalf("unexpected root status text: %q", out)
	}
	mustCLI(t, cli.ExitOK, "provenance", "root", "retire", "--store", trStore, "--root-id", "r1")
	mustCLI(t, cli.ExitUsageOrConfig, "provenance", "root", "update", "--store", trStore, "--root-id", "r3", "--version", "3", "--file", fakeRoot, "--expires-at", "bad-ts")
	mustCLI(t, cli.ExitUsageOrConfig, "provenance", "bogus")

	// Unsupported/missing key provenance verify fails closed (ExitPolicyDenied or Usage).
	envPath := filepath.Join(tmp, "env.json")
	_ = os.WriteFile(envPath, []byte(`{}`), 0o600)
	if out, _ := mustCLI(t, cli.ExitPolicyDenied, "provenance", "verify", "--envelope", envPath, "--digest", "sha256:"+hex.EncodeToString(sum256[:])); !strings.Contains(out, "verified=false") {
		t.Fatalf("unexpected provenance verify text: %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "provenance", "verify", "--envelope", envPath, "--key", "badfmt")
	mustCLI(t, cli.ExitIntegrityFailed, "provenance", "verify", "--envelope", envPath, "--sigstore-root", artPath)

	// 6. install plan -> verify -> sbom export -> install apply dry-run / missing confirm (text).
	projDir := filepath.Join(tmp, "proj")
	_ = os.MkdirAll(projDir, 0o755)
	pkgBytes := []byte("fake-tgz-bytes")
	pkgSHA512 := sha512.Sum512(pkgBytes)
	pkgSRI := "sha512-" + base64.StdEncoding.EncodeToString(pkgSHA512[:])
	pkgFile := filepath.Join(tmp, "demo-1.0.0.tgz")
	_ = os.WriteFile(pkgFile, pkgBytes, 0o600)
	mustCLI(t, cli.ExitOK, "artifact", "store", "--file", pkgFile, "--sri", pkgSRI, "--store", artStore)

	lockFile := filepath.Join(projDir, "package-lock.json")
	_ = os.WriteFile(lockFile, []byte(`{
		"name": "demo-app",
		"version": "1.0.0",
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "demo-app", "version": "1.0.0", "dependencies": {"demo": "1.0.0"}},
			"node_modules/demo": {
				"version": "1.0.0",
				"resolved": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz",
				"integrity": "`+pkgSRI+`"
			}
		}
	}`), 0o600)

	planPath := filepath.Join(tmp, "plan.json")
	allowPol := filepath.Join(tmp, "allow-pol.json")
	ap := supplypolicy.DefaultPolicy()
	ap.PolicyVersion = "m081"
	apBytes, _ := json.Marshal(ap)
	_ = os.WriteFile(allowPol, apBytes, 0o600)
	auditPath := filepath.Join(tmp, "audit.jsonl")

	// First plan without --store emits notice that artifacts are unverified; install verify --strict fails closed.
	_, errOut := mustCLI(t, cli.ExitOK, "install", "plan", "--ecosystem", "npm", "--lockfile", lockFile, "--target-dir", projDir, "--output", planPath, "--policy", allowPol)
	if !strings.Contains(errOut, "not all artifacts were verified") {
		t.Fatalf("expected unverified artifact notice, got %q", errOut)
	}
	mustCLI(t, cli.ExitIntegrityFailed, "install", "verify", "--plan", planPath, "--policy", allowPol, "--strict")
	// Planning from a lockfile outside --target-dir is rejected.
	outsideLock := filepath.Join(tmp, "outside-package-lock.json")
	_ = os.WriteFile(outsideLock, []byte(`{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"}}}`), 0o600)
	mustCLI(t, cli.ExitUsageOrConfig, "install", "plan", "--ecosystem", "npm", "--lockfile", outsideLock, "--target-dir", projDir, "--output", planPath)
	// Generating an SBOM from an unverified plan fails closed.
	mustCLI(t, cli.ExitIntegrityFailed, "sbom", "export", "--plan", planPath, "--output", filepath.Join(tmp, "bad.cdx.json"))

	// Verified plan -> verify -> sbom export (file & stdout `-`) -> dry-run & missing confirm.
	if out, _ := mustCLI(t, cli.ExitOK, "install", "plan", "--ecosystem", "npm", "--lockfile", lockFile, "--target-dir", projDir, "--output", planPath, "--policy", allowPol, "--store", artStore, "--audit", auditPath); !strings.Contains(out, "verified=true") {
		t.Fatalf("expected verified=true plan text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "install", "verify", "--plan", planPath, "--policy", allowPol, "--strict"); !strings.Contains(out, "Valid: true") {
		t.Fatalf("expected Valid: true text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "sbom", "export", "--plan", planPath, "--output", "-"); !strings.Contains(out, "CycloneDX") {
		t.Fatalf("expected CycloneDX JSON on stdout for --output -: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "sbom", "export", "--plan", planPath, "--output", filepath.Join(tmp, "bom.json")); !strings.Contains(out, "SBOM written:") {
		t.Fatalf("unexpected sbom export text: %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "sbom", "bogus")
	if out, _ := mustCLI(t, cli.ExitOK, "install", "apply", "--plan", planPath, "--policy", allowPol, "--dry-run"); !strings.Contains(out, "DRY RUN") {
		t.Fatalf("unexpected dry-run text: %q", out)
	}
	mustCLI(t, cli.ExitPolicyDenied, "install", "apply", "--plan", planPath, "--policy", allowPol)
	mustCLI(t, cli.ExitUsageOrConfig, "install", "bogus")

	// 7. cache status & verify (clean + corrupted entry triggers ExitIntegrityFailed).
	cacheDir := filepath.Join(tmp, "cache")
	c, err := cache.Open(cacheDir, cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(cache.Entry{
		Key:      cache.Key{Ecosystem: "pypi", RegistryID: "pypi.org", Name: "requests", Version: "2.32.3"},
		Outcome:  cache.OutcomeVerifiedResponse,
		Metadata: json.RawMessage(`{"ok":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "cache", "status", "--cache", cacheDir); !strings.Contains(out, "Entries: 1") {
		t.Fatalf("unexpected cache status text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "cache", "verify", "--cache", cacheDir); !strings.Contains(out, "Valid: true") {
		t.Fatalf("unexpected cache verify text: %q", out)
	}
	entries, _ := os.ReadDir(cacheDir)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			p := filepath.Join(cacheDir, e.Name())
			_ = os.WriteFile(p, []byte("{corrupt"), 0o600)
		}
	}
	mustCLI(t, cli.ExitIntegrityFailed, "cache", "verify", "--cache", cacheDir)
	mustCLI(t, cli.ExitIntegrityFailed, "cache", "verify", "--cache", cacheDir, "--json")
	mustCLI(t, cli.ExitUsageOrConfig, "cache", "bogus")

	// 8. trust list|enroll|revoke & corrupt trust store fail closed.
	trustFile := filepath.Join(tmp, "trust.json")
	ts, err := tooltrust.Open(trustFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.Save()
	fpHex := strings.Repeat("b", 64)
	if out, _ := mustCLI(t, cli.ExitOK, "trust", "enroll", "--trust", trustFile, "--server", "srv-a", "--tool", "read", "--fingerprint", fpHex); !strings.Contains(out, "TRUSTED srv-a/read") {
		t.Fatalf("unexpected trust enroll text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "trust", "list", "--trust", trustFile); !strings.Contains(out, "srv-a") {
		t.Fatalf("unexpected trust list text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "trust", "revoke", "--trust", trustFile, "--server", "srv-a", "--tool", "read"); !strings.Contains(out, "REVOKED srv-a/read") {
		t.Fatalf("unexpected trust revoke text: %q", out)
	}
	_ = os.WriteFile(trustFile, []byte("{corrupt-trust"), 0o600)
	mustCLI(t, cli.ExitIntegrityFailed, "trust", "list", "--trust", trustFile)
	mustCLI(t, cli.ExitIntegrityFailed, "trust", "enroll", "--trust", trustFile, "--server", "s", "--tool", "t", "--fingerprint", fpHex)
	mustCLI(t, cli.ExitIntegrityFailed, "trust", "revoke", "--trust", trustFile, "--server", "s", "--tool", "t")
	mustCLI(t, cli.ExitUsageOrConfig, "trust", "bogus")
	mustCLI(t, cli.ExitUsageOrConfig, "tools", "bogus")

	// 9. package check text mode against synthetic TLS/local HTTP server & bad flag checks.
	mux := http.NewServeMux()
	mux.HandleFunc("/pypi/demo/json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"info": map[string]any{"name": "demo", "version": "1.0.0"},
			"releases": map[string]any{
				"1.0.0": []map[string]any{{
					"filename":             "demo-1.0.0-py3-none-any.whl",
					"packagetype":          "bdist_wheel",
					"upload_time_iso_8601": "2020-01-01T00:00:00Z",
					"digests":              map[string]string{"sha256": strings.Repeat("c", 64)},
				}},
			},
		})
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	// Standard system trust rejects the ephemeral test server cert -> deterministic fail-closed denial.
	if out, _ := mustCLI(t, cli.ExitPolicyDenied, "package", "check", "--registry", "pypi", "--name", "demo", "--version", "1.0.0", "--registry-url", srv.URL, "--config", cfgPath); !strings.Contains(out, "Decision:") && !strings.Contains(out, "Status:") {
		t.Fatalf("unexpected package check text output: %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "package", "unknown")

	// Suppress unused import notice if provenance package used indirectly.
	_ = provenance.StatusVerified
	_ = config.ModeGateway
}
