package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_M081_VersionDoctorInitPolicyAndSubcommandEdges(t *testing.T) {
	tmp := t.TempDir()

	// 1. version text/json/bad flag.
	if code, _, _ := runCLIWithIO([]string{"version", "--bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on version --bad, got %d", code)
	}
	if code, out, _ := runCLIWithIO([]string{"version"}); code != ExitOK || !strings.Contains(out, "kernveil ") {
		t.Fatalf("expected version text output, got code=%d out=%q", code, out)
	}
	if code, out, _ := runCLIWithIO([]string{"version", "--json"}); code != ExitOK || !strings.Contains(out, `"runtime_ai_ml_deps": false`) {
		t.Fatalf("expected version json output, got code=%d out=%q", code, out)
	}

	// 2. init create, existing without --force, --force overwrite, write-to-dir failure.
	cfgPath := filepath.Join(tmp, "kv.json")
	if code, out, _ := runCLIWithIO([]string{"init", "--output", cfgPath}); code != ExitOK || !strings.Contains(out, "Created default-deny") {
		t.Fatalf("expected init success, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"init", "--output", cfgPath}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on existing file without --force, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"init", "--output", tmp, "--force"}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError writing config to dir, got %d", code)
	}

	// 3. doctor text/json with valid & invalid config.
	badCfg := filepath.Join(tmp, "bad.json")
	_ = os.WriteFile(badCfg, []byte("{bad"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"doctor", "--config", cfgPath}); code != ExitOK {
		t.Fatalf("expected doctor valid ExitOK, got %d", code)
	}
	if code, out, _ := runCLIWithIO([]string{"doctor", "--config", badCfg, "--json"}); code != ExitUsageOrConfig || !strings.Contains(out, `"config_status": "invalid"`) {
		t.Fatalf("expected doctor invalid config json, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"doctor", "--config", badCfg}); code != ExitUsageOrConfig {
		t.Fatalf("expected doctor invalid config text ExitUsageOrConfig, got %d", code)
	}

	// 4. policy validate / explain / simulate text/json/errors.
	if code, _, _ := runCLIWithIO([]string{"policy"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty policy, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"policy", "validate", "--config", cfgPath}); code != ExitOK {
		t.Fatalf("expected policy validate text ExitOK, got %d", code)
	}
	if code, out, _ := runCLIWithIO([]string{"policy", "validate", "--config", cfgPath, "--json"}); code != ExitOK || !strings.Contains(out, `"valid": true`) {
		t.Fatalf("expected policy validate json, got code=%d out=%q", code, out)
	}
	if code, out, _ := runCLIWithIO([]string{"policy", "validate", "--config", badCfg, "--json"}); code != ExitUsageOrConfig || !strings.Contains(out, `"valid": false`) {
		t.Fatalf("expected policy validate invalid json, got code=%d out=%q", code, out)
	}
	if code, out, _ := runCLIWithIO([]string{"policy", "explain", "--config", cfgPath, "--tool", "t1"}); code != ExitOK || !strings.Contains(out, "DENY") {
		t.Fatalf("expected ExitOK explaining DENY, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"policy", "explain", "--config", badCfg, "--tool", "t1"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad config policy explain, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"policy", "explain", "--config", cfgPath, "--tool", "t1", "--args", "{bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad --args JSON, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"policy", "simulate", "--config", cfgPath, "--tool", "t1", "--json"}); code != ExitPolicyDenied && code != ExitOK {
		t.Fatalf("expected policy simulate exit ExitPolicyDenied/ExitOK, got %d", code)
	}

	// 5. cache status / verify error & clean paths, sbom export text/json/errors, audit verify tampered, artifact sri/digest, package check, help flags.
	if code, out, _ := runCLIWithIO([]string{"help"}); code != ExitOK || !strings.Contains(out, "Exit Codes:") {
		t.Fatalf("expected help output, got code=%d", code)
	}
	if code, _, _ := runCLIWithIO([]string{}); code != ExitUsageOrConfig {
		t.Fatalf("expected usage exit on no args, got %d", code)
	}
	if code, out, _ := runCLIWithIO([]string{"cache", "status", "--cache", tmp}); code != ExitOK || !strings.Contains(out, "Entries:") {
		t.Fatalf("expected cache status ExitOK, got code=%d out=%q", code, out)
	}
	if code, out, _ := runCLIWithIO([]string{"cache", "status", "--cache", tmp, "--json"}); code != ExitOK || !strings.Contains(out, `"entries"`) {
		t.Fatalf("expected cache status json, got code=%d out=%q", code, out)
	}
	if code, out, _ := runCLIWithIO([]string{"cache", "verify", "--cache", tmp}); code != ExitIntegrityFailed || !strings.Contains(out, "Invalid:") {
		t.Fatalf("expected cache verify text ExitIntegrityFailed on dirty cache dir, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"cache", "verify", "--cache", tmp, "--json"}); code != ExitIntegrityFailed {
		t.Fatalf("expected cache verify json ExitIntegrityFailed, got code=%d", code)
	}
	cleanCache := filepath.Join(tmp, "clean-cache")
	if code, out, _ := runCLIWithIO([]string{"cache", "verify", "--cache", cleanCache}); code != ExitOK || !strings.Contains(out, "Valid: true") {
		t.Fatalf("expected clean cache verify ExitOK, got code=%d out=%q", code, out)
	}
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"cache", "status", "--cache", blocker}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on file-as-cache, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"cache", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown cache subcommand, got %d", code)
	}

	// sbom export error paths (missing --plan, corrupt plan).
	lockPath := filepath.Join(tmp, "package-lock.json")
	_ = os.WriteFile(lockPath, []byte(`{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0"}}}`), 0o600)
	if code, _, _ := runCLIWithIO([]string{"sbom", "export", "--plan", filepath.Join(tmp, "missing-plan.json"), "--output", "-"}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on missing sbom plan, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"sbom", "export"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty sbom export, got %d", code)
	}

	// audit list/verify tampered/missing/unknown.
	if code, _, _ := runCLIWithIO([]string{"audit", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown audit cmd, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "list", "--audit", filepath.Join(tmp, "missing.jsonl")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing audit list, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "verify", "--audit", filepath.Join(tmp, "missing.jsonl")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing audit verify, got %d", code)
	}
	tamperedJ := filepath.Join(tmp, "bad-audit.jsonl")
	_ = os.WriteFile(tamperedJ, []byte("{bad\n"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"audit", "verify", "--audit", tamperedJ}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on invalid audit text, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "verify", "--audit", tamperedJ, "--json"}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on invalid audit json, got %d", code)
	}

	// package check invalid registry / flags.
	if code, _, _ := runCLIWithIO([]string{"package", "check", "--registry", "unknown", "--name", "lodash"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unsupported package check registry, got %d", code)
	}
	// collectExpected digest flag errors (--sha512, --sri, --digest).
	if code, _, _ := runCLIWithIO([]string{"artifact", "verify", "--file", lockPath, "--sha512", "bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad --sha512, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"artifact", "verify", "--file", lockPath, "--sri", "bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad --sri, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"artifact", "verify", "--file", lockPath, "--digest", "bad"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad --digest, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"dependency", "graph", "--lockfile", lockPath}); code != ExitOK {
		t.Fatalf("expected ExitOK dependency graph text, got %d", code)
	}

	// tools fingerprint (missing, bad JSON, valid JSON & text, unknown subcommand).
	if code, _, _ := runCLIWithIO([]string{"tools", "fingerprint"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty tools fingerprint, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"tools", "fingerprint", "--manifest", filepath.Join(tmp, "missing.json")}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError on missing manifest, got %d", code)
	}
	badMan := filepath.Join(tmp, "bad-manifest.json")
	_ = os.WriteFile(badMan, []byte("{bad"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"tools", "fingerprint", "--manifest", badMan}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad manifest JSON, got %d", code)
	}
	goodMan := filepath.Join(tmp, "good-manifest.json")
	_ = os.WriteFile(goodMan, []byte(`{"server_id":"srv","name":"echo","description":"echo","input_schema":{"type":"object"}}`), 0o600)
	if code, out, _ := runCLIWithIO([]string{"tools", "fingerprint", "--manifest", goodMan}); code != ExitOK || !strings.Contains(out, "Fingerprint:") {
		t.Fatalf("expected ExitOK tools fingerprint text, got code=%d out=%q", code, out)
	}
	if code, out, _ := runCLIWithIO([]string{"tools", "fingerprint", "--manifest", goodMan, "--json"}); code != ExitOK || !strings.Contains(out, `"fingerprint"`) {
		t.Fatalf("expected ExitOK tools fingerprint json, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"tools", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown tools subcmd, got %d", code)
	}

	// policy explain --json and unknown subcommand.
	if code, out, _ := runCLIWithIO([]string{"policy", "explain", "--config", cfgPath, "--tool", "t1", "--json"}); code != ExitOK || !strings.Contains(out, `"allowed": false`) {
		t.Fatalf("expected policy explain json output, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"policy", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown policy subcmd, got %d", code)
	}

	// package check with --config, bad config, and insecure URL rejection.
	if code, _, _ := runCLIWithIO([]string{"package", "check", "--registry", "pypi", "--name", "requests", "--config", badCfg}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on bad config package check, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"package", "check", "--registry", "pypi", "--name", "requests", "--config", cfgPath, "--min-age-days", "30", "--registry-url", "http://127.0.0.1:1"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig rejecting insecure http registry in package check, got %d", code)
	}
}
