package integration_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/audit"
)

func TestCompiledReleaseBinaryJourneysAndStateContinuityAcrossUpgrade(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping compiled binary upgrade continuity suite in -short mode")
	}

	goBin := findGoExecutable(t)
	if goBin == "" {
		t.Skip("go compiler binary not present in this environment")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	v1Bin := filepath.Join(tmp, "kernveil-v1"+ext)
	v2Bin := filepath.Join(tmp, "kernveil-v2"+ext)

	buildVer := func(outPath, ver, commit, ch, st string) {
		t.Helper()
		ldflags := "-s -w -buildid= " +
			"-X github.com/aaryx/kernveil/internal/buildinfo.Version=" + ver + " " +
			"-X github.com/aaryx/kernveil/internal/buildinfo.Commit=" + commit + " " +
			"-X github.com/aaryx/kernveil/internal/buildinfo.Channel=" + ch + " " +
			"-X github.com/aaryx/kernveil/internal/buildinfo.BuildStatus=" + st
		cmd := exec.Command(goBin, "build", "-trimpath", "-ldflags="+ldflags, "-o", outPath, "./cmd/kernveil")
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s failed: %v\n%s", ver, err, string(out))
		}
	}

	buildVer(v1Bin, "v0.6.0-sim", "1111111", "release", "release")
	buildVer(v2Bin, "v0.7.0-rc.1", "2222222", "rc", "pre-release")

	workDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(workDir, "kernveil.json")
	idDir := filepath.Join(workDir, "identity")
	auditPath := filepath.Join(workDir, "audit.jsonl")
	cpPath := filepath.Join(workDir, "checkpoint.json")
	bundleDir := filepath.Join(workDir, "evidence")
	snapDir := filepath.Join(workDir, "snapshots")
	wsDir := filepath.Join(workDir, "ws")
	_ = os.MkdirAll(wsDir, 0o755)
	_ = os.WriteFile(filepath.Join(wsDir, "app.txt"), []byte("mission-07-continuity\n"), 0o600)

	runBin := func(bin string, wantExit int, args ...string) string {
		t.Helper()
		var out, errB bytes.Buffer
		cmd := exec.Command(bin, args...)
		cmd.Dir = workDir
		cmd.Stdout = &out
		cmd.Stderr = &errB
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %v: %v", args, err)
			}
		}
		if code != wantExit {
			t.Fatalf("%s %v: exit=%d want=%d stdout=%s stderr=%s", filepath.Base(bin), args, code, wantExit, out.String(), errB.String())
		}
		return out.String()
	}

	// Binary v1 initializes state and creates checkpoints/evidence/snapshots.
	v1Out := runBin(v1Bin, 0, "version", "--json")
	if !strings.Contains(v1Out, `"version": "v0.6.0-sim"`) {
		t.Fatalf("unexpected v1 version output: %s", v1Out)
	}
	runBin(v1Bin, 0, "init", "--output", cfgPath)
	runBin(v1Bin, 0, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-cp", "--purpose", "audit_checkpoint", "--json")
	runBin(v1Bin, 0, "identity", "init", "--identity-dir", idDir, "--issuer", "ops-ev", "--purpose", "evidence", "--json")
	runBin(v1Bin, 0, "snapshot", "create", "--snapshot-dir", snapDir, "--root", wsDir, "--session", "kvs-m07", "--json")
	j, jerr := audit.OpenJournal(auditPath, nil)
	if jerr != nil {
		t.Fatal(jerr)
	}
	if _, jerr := j.Append(t.Context(), audit.EventInput{SessionID: "kvs-m07", ActionCategory: "release_continuity", TargetIdentity: "state", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded}); jerr != nil {
		t.Fatal(jerr)
	}
	_ = j.Close()
	runBin(v1Bin, 0, "audit", "checkpoint", "create", "--audit", auditPath, "--identity-dir", idDir, "--issuer", "ops-cp", "--out", cpPath, "--json")
	runBin(v1Bin, 0, "evidence", "export", "--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--issuer", "ops-ev", "--out", bundleDir, "--json")

	// Simulate upgrade: Binary v2 verifies version metadata, config, doctor, existing keys, checkpoint, evidence, and fail-closed schema/mode boundaries.
	v2Out := runBin(v2Bin, 0, "version", "--json")
	var v2JSON map[string]any
	if err := json.Unmarshal([]byte(v2Out), &v2JSON); err != nil {
		t.Fatalf("decode v2 version json: %v", err)
	}
	if v2JSON["version"] != "v0.7.0-rc.1" || v2JSON["channel"] != "rc" || v2JSON["build_status"] != "pre-release" || v2JSON["commit"] != "2222222" {
		t.Fatalf("unexpected v2 buildinfo: %v", v2JSON)
	}

	docOut := runBin(v2Bin, 0, "doctor", "--config", cfgPath, "--json")
	if !strings.Contains(docOut, `"config_status": "valid"`) || !strings.Contains(docOut, `"version": "v0.7.0-rc.1"`) {
		t.Fatalf("unexpected v2 doctor output: %s", docOut)
	}
	runBin(v2Bin, 0, "policy", "validate", "--config", cfgPath)
	runBin(v2Bin, 0, "audit", "verify", "--audit", auditPath, "--json")
	runBin(v2Bin, 0, "audit", "checkpoint", "verify", "--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--json")
	runBin(v2Bin, 0, "evidence", "verify", "--bundle", bundleDir, "--identity-dir", idDir, "--json")

	// Future/unrecognized schema version config fails closed with exit 2 (never silently accepted).
	badCfg := filepath.Join(workDir, "future.json")
	_ = os.WriteFile(badCfg, []byte(`{"schema_version":99,"mode":"GATEWAY"}`), 0o600)
	runBin(v2Bin, 2, "policy", "validate", "--config", badCfg)
}
