package cli_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/cli"
)

// TestHelperProcessCLI re-executes the test binary as the real KERNVEIL CLI.
func TestHelperProcessCLI(t *testing.T) {
	if os.Getenv("KERNVEIL_HELPER_CLI") != "1" {
		t.Skip("helper only")
	}
	raw := os.Getenv("KERNVEIL_CLI_ARGS")
	var args []string
	if raw != "" {
		args = strings.Split(raw, "\x1f")
	}
	code := cli.Run(t.Context(), args, cli.IO{
		Stdin:   strings.NewReader(""),
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		Environ: os.Environ(),
	})
	os.Exit(code)
}

func runRealCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=TestHelperProcessCLI")
	cmd.Env = append(os.Environ(), "KERNVEIL_HELPER_CLI=1", "KERNVEIL_CLI_ARGS="+strings.Join(args, "\x1f"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run CLI: %v", err)
	}
	return stdout.String(), stderr.String(), code
}

func runCLIInProcess(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.Run(t.Context(), args, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Environ: os.Environ(),
	})
	return out.String(), errOut.String(), code
}

func TestCLISubprocessArtifactVerifyExitCodes(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("subprocess artifact")
	path := filepath.Join(dir, "artifact.bin")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	stdout, stderr, code := runRealCLI(t, "artifact", "verify", "--file", path, "--sha256", hexSum, "--json")
	if code != 0 {
		t.Fatalf("expected success, got %d stderr=%s", code, stderr)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res["verified"] != true {
		t.Fatalf("unexpected JSON: %v %s", err, stdout)
	}
	_, _, code = runRealCLI(t, "artifact", "verify", "--file", path, "--sha256", strings.Repeat("0", 64))
	if code != 4 {
		t.Fatalf("expected integrity exit 4, got %d", code)
	}
	_, _, code = runRealCLI(t, "artifact", "verify", "--file", path, "--digest", "md5:deadbeef")
	if code != 2 {
		t.Fatalf("expected usage exit 2, got %d", code)
	}
}

func TestCLISubprocessInstallRequiresConfirmation(t *testing.T) {
	plan, _, store := buildNPMPlanFixture(t)
	planPath := filepath.Join(t.TempDir(), "plan.json")
	writeJSONFile(t, planPath, plan)
	_, stderr, code := runRealCLI(t, "install", "apply", "--plan", planPath, "--store", store,
		"--audit", filepath.Join(t.TempDir(), "audit.jsonl"), "--installer", "definitely-not-executed")
	if code != 3 {
		t.Fatalf("expected policy denial without --confirm, got %d stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "--confirm") {
		t.Fatalf("expected explicit confirmation message, got %s", stderr)
	}
}

const pypiFixturePayload = "wheel payload bytes"

func pypiRegistry(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	sum := sha256.Sum256([]byte(pypiFixturePayload))
	hexSum := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/demo/json":
			_, _ = w.Write([]byte(`{
              "info": {"name":"demo","version":"2.0.0","requires_python":">=3.9","requires_dist":["dep>=1.0; python_version>='3.9'"]},
              "releases": {
                "1.0.0": [{"upload_time_iso_8601":"2024-01-01T00:00:00Z"}],
                "2.0.0": [{"upload_time_iso_8601":"2024-06-01T00:00:00Z"}]
              },
              "urls": []
            }`))
		case "/pypi/demo/1.0.0/json":
			_, _ = w.Write([]byte(`{
              "info": {"name":"demo","version":"1.0.0"},
              "urls": [{"filename":"demo-1.0.0-py3-none-any.whl","packagetype":"bdist_wheel",
                "url":"` + srvURL(r) + `/files/demo.whl","digests":{"sha256":"` + hexSum + `"},
                "size":` + itoa(len(pypiFixturePayload)) + `,"requires_python":">=3.9","yanked":false}]
            }`))
		case "/files/demo.whl":
			_, _ = w.Write([]byte(pypiFixturePayload))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hexSum
}

func srvURL(r *http.Request) string {
	return "http://" + r.Host
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestCLIPackageVerifyAndExplain(t *testing.T) {
	srv, hexSum := pypiRegistry(t)
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "demo.whl")
	if err := os.WriteFile(artifactPath, []byte(pypiFixturePayload), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLIInProcess(t, "package", "verify", "--registry", "pypi", "--name", "demo", "--version", "1.0.0",
		"--registry-url", srv.URL, "--allow-insecure-registry", "--artifact", artifactPath, "--json")
	if code != 0 {
		t.Fatalf("expected allow, got %d stderr=%s out=%s", code, errOut, out)
	}
	var res struct {
		Decision struct {
			Allowed       bool   `json:"allowed"`
			PrimaryReason string `json:"primary_reason"`
		} `json:"decision"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Decision.Allowed || res.Decision.PrimaryReason != "POLICY_CHECKS_SATISFIED" {
		t.Fatalf("unexpected decision: %+v", res.Decision)
	}

	// Tampered artifact must fail integrity before any policy allow.
	badPath := filepath.Join(dir, "bad.whl")
	if err := os.WriteFile(badPath, []byte("different bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, code = runCLIInProcess(t, "package", "verify", "--registry", "pypi", "--name", "demo", "--version", "1.0.0",
		"--registry-url", srv.URL, "--allow-insecure-registry", "--artifact", badPath)
	if code != 4 {
		t.Fatalf("expected integrity failure 4, got %d", code)
	}

	// Explain output must include stable reason codes.
	out, _, code = runCLIInProcess(t, "package", "explain", "--registry", "pypi", "--name", "demo", "--version", "1.0.0",
		"--registry-url", srv.URL, "--allow-insecure-registry", "--artifact", artifactPath)
	if code != 0 || !strings.Contains(out, "PrimaryReason: POLICY_CHECKS_SATISFIED") {
		t.Fatalf("unexpected explain output (%d): %s", code, out)
	}

	// A package that does not exist is distinguished from registry unavailability.
	_, _, code = runCLIInProcess(t, "package", "verify", "--registry", "pypi", "--name", "ghost", "--version", "1.0.0",
		"--registry-url", srv.URL, "--allow-insecure-registry")
	if code != 3 {
		t.Fatalf("expected policy denial for missing package, got %d", code)
	}
	_ = hexSum
}

func TestCLIPackageInspectShowsArtifacts(t *testing.T) {
	srv, _ := pypiRegistry(t)
	out, errOut, code := runCLIInProcess(t, "package", "inspect", "--registry", "pypi", "--name", "demo", "--version", "1.0.0",
		"--registry-url", srv.URL, "--allow-insecure-registry")
	if code != 0 {
		t.Fatalf("inspect failed: %d %s", code, errOut)
	}
	if !strings.Contains(out, "Artifacts: 1") || !strings.Contains(out, "demo-1.0.0-py3-none-any.whl") {
		t.Fatalf("artifact evidence missing: %s", out)
	}
}

func TestCLIDependencyScanAndGraph(t *testing.T) {
	dir := t.TempDir()
	lock := `{
      "name": "app", "version": "1.0.0", "lockfileVersion": 3,
      "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"a": "^1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
          "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}
      }
    }`
	lockPath := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	policy := `{
      "schema_version": 1, "policy_version": "cli.v1",
      "ecosystems": ["npm","pypi"], "registries": ["npm","pypi"],
      "registry_hosts": ["registry.npmjs.org","pypi.org"],
      "allowed_sources": ["REGISTRY"], "require_artifact_digest": true,
      "require_complete_closure": true, "max_dependency_depth": 16, "max_dependency_count": 100,
      "min_package_age_days": 0, "min_version_age_days": 0
    }`
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLIInProcess(t, "dependency", "scan", "--lockfile", lockPath, "--policy", policyPath, "--json")
	if code != 0 {
		t.Fatalf("scan failed: %d %s %s", code, errOut, out)
	}
	if !strings.Contains(out, `"allowed": true`) {
		t.Fatalf("expected allow decision: %s", out)
	}
	out, _, code = runCLIInProcess(t, "dependency", "graph", "--lockfile", lockPath, "--json")
	if code != 0 || !strings.Contains(out, `"graph_digest"`) {
		t.Fatalf("graph output missing digest (%d): %s", code, out)
	}

	// An unresolved runtime dependency makes the closure incomplete.
	broken := strings.Replace(lock, `"dependencies": {"a": "^1.0.0"}`, `"dependencies": {"a": "^1.0.0", "missing": "^2"}`, 1)
	brokenPath := filepath.Join(dir, "broken-lock.json")
	if err := os.WriteFile(brokenPath, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, code = runCLIInProcess(t, "dependency", "scan", "--lockfile", brokenPath, "--policy", policyPath)
	if code != 3 {
		t.Fatalf("expected policy denial for incomplete closure, got %d", code)
	}
}

func TestCLIInstallPlanVerifyApplyDryRunAndSBOM(t *testing.T) {
	plan, planPath, storeDir := buildNPMPlanFixture(t)
	_ = plan

	out, errOut, code := runCLIInProcess(t, "install", "verify", "--plan", planPath, "--strict", "--json")
	if code != 0 {
		t.Fatalf("strict verify failed: %d %s %s", code, errOut, out)
	}
	out, errOut, code = runCLIInProcess(t, "install", "apply", "--plan", planPath, "--store", storeDir, "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("dry-run failed: %d %s", code, errOut)
	}
	if strings.Contains(out, "Installed") || !strings.Contains(out, "--ignore-scripts") {
		t.Fatalf("dry-run must show script restriction and no execution: %s", out)
	}
	sbomPath := filepath.Join(t.TempDir(), "bom.json")
	out, errOut, code = runCLIInProcess(t, "sbom", "export", "--plan", planPath, "--output", sbomPath, "--json")
	if code != 0 {
		t.Fatalf("sbom export failed: %d %s %s", code, errOut, out)
	}
	data, err := os.ReadFile(sbomPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "kernveil:inventory_scope") || !strings.Contains(string(data), `"RESOLVED_NOT_INSTALLED"`) {
		t.Fatalf("SBOM scope missing: %s", data)
	}
}

func TestCLICacheStatusAndVerify(t *testing.T) {
	dir := t.TempDir()
	out, errOut, code := runCLIInProcess(t, "cache", "status", "--cache", dir)
	if code != 0 || !strings.Contains(out, "Entries: 0") {
		t.Fatalf("cache status failed: %d %s %s", code, errOut, out)
	}
	out, _, code = runCLIInProcess(t, "cache", "verify", "--cache", dir, "--json")
	if code != 0 || !strings.Contains(out, `"valid": true`) {
		t.Fatalf("cache verify failed: %d %s", code, out)
	}
}

// --- fixtures ---

func buildNPMPlanFixture(t *testing.T) ([]byte, string, string) {
	t.Helper()
	dir := t.TempDir()
	payload := []byte("npm tarball payload")
	sum := sha512.Sum512(payload)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	lock := `{
      "name": "app", "version": "1.0.0", "lockfileVersion": 3,
      "packages": {
        "": {"name": "app", "version": "1.0.0", "dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
          "integrity": "` + integrity + `"}
      }
    }`
	lockPath := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(lockPath, []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(dir, "store")
	// Seed the store with bytes matching the declared SHA-512 digest.
	storeSeed := filepath.Join(dir, "seed.tgz")
	if err := os.WriteFile(storeSeed, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := runCLIInProcess(t, "artifact", "store", "--file", storeSeed, "--sri", integrity, "--store", storeDir, "--json")
	if code != 0 {
		t.Fatalf("seed store failed: %d %s %s", code, errOut, out)
	}
	planPath := filepath.Join(dir, "plan.json")
	out, errOut, code = runCLIInProcess(t, "install", "plan", "--ecosystem", "npm", "--lockfile", lockPath,
		"--target-dir", dir, "--store", storeDir, "--output", planPath, "--json")
	if code != 0 {
		t.Fatalf("install plan failed: %d %s %s", code, errOut, out)
	}
	data, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	return data, planPath, storeDir
}

func writeJSONFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if len(data) == 0 {
		t.Fatal("empty plan fixture")
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
