package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIMission05HelperProcess(t *testing.T) {
	if os.Getenv("KERNVEIL_CLI_M05_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Exit(Run(context.Background(), os.Args[i+1:], IO{}))
		}
	}
	os.Exit(ExitUsageOrConfig)
}

func runSubprocessCLI(t *testing.T, exePath string, args ...string) (string, string, int) {
	t.Helper()
	fullArgs := append([]string{"-test.run=^TestCLIMission05HelperProcess$", "--"}, args...)
	cmd := exec.Command(exePath, fullArgs...)
	cmd.Env = append(os.Environ(), "KERNVEIL_CLI_M05_HELPER=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec %v failed: %v", args, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func TestCLISubprocessMission05AuditIncidentEvidenceSnapshotRecovery(t *testing.T) {
	temp := t.TempDir()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	// 1. Version check.
	vOut, _, vCode := runSubprocessCLI(t, exePath, "version", "--json")
	if vCode != 0 || !strings.Contains(vOut, "0.5.0-mission05") {
		t.Fatalf("expected 0.5.0-mission05 version output, got code=%d out=%s", vCode, vOut)
	}

	ws := filepath.Join(temp, "workspace")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "doc.txt"), []byte("baseline-doc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	snapDir := filepath.Join(temp, "snapshots")
	recDir := filepath.Join(temp, "recovery")
	idDir := filepath.Join(temp, "identity")
	appDir := filepath.Join(temp, "approvals")
	auditPath := filepath.Join(temp, "audit", "audit.jsonl")
	cpPath := filepath.Join(temp, "checkpoint.json")
	bundleDir := filepath.Join(temp, "evidence-bundle")

	// 2. Init purpose-isolated keys (capability default + checkpoint + evidence).
	if _, stderr, code := runSubprocessCLI(t, exePath, "identity", "init", "--identity-dir", idDir, "--issuer", "cap-auth"); code != 0 {
		t.Fatalf("identity init cap-auth failed (%d): %s", code, stderr)
	}
	if _, stderr, code := runSubprocessCLI(t, exePath, "identity", "init", "--identity-dir", idDir, "--issuer", "chk-auth", "--purpose", "audit_checkpoint"); code != 0 {
		t.Fatalf("identity init chk-auth failed (%d): %s", code, stderr)
	}
	if _, stderr, code := runSubprocessCLI(t, exePath, "identity", "init", "--identity-dir", idDir, "--issuer", "ev-auth", "--purpose", "evidence"); code != 0 {
		t.Fatalf("identity init ev-auth failed (%d): %s", code, stderr)
	}

	// 3. Create DomainRecovery session.
	sOut, stderr, code := runSubprocessCLI(t, exePath, "session", "create",
		"--identity-dir", idDir, "--principal", "operator", "--issuer", "cap-auth",
		"--domain", "filesystem_recovery", "--policy-digest", "sha256:pol-cli", "--json")
	if code != 0 {
		t.Fatalf("session create failed (%d): %s", code, stderr)
	}
	var sessResp struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal([]byte(sOut), &sessResp); err != nil || sessResp.SessionID == "" {
		t.Fatalf("decode session response %q: %v", sOut, err)
	}

	// 4. Snapshot create & verify -> mutate workspace -> diff -> recovery plan -> preview -> approve -> apply -> verify!
	snOut, stderr, code := runSubprocessCLI(t, exePath, "snapshot", "create",
		"--root", ws, "--snapshot-dir", snapDir, "--session", sessResp.SessionID, "--json")
	if code != 0 {
		t.Fatalf("snapshot create failed (%d): %s", code, stderr)
	}
	var snapResp struct {
		SnapshotID string `json:"snapshot_id"`
	}
	if err := json.Unmarshal([]byte(snOut), &snapResp); err != nil || snapResp.SnapshotID == "" {
		t.Fatalf("decode snapshot %q: %v", snOut, err)
	}

	_ = os.WriteFile(filepath.Join(ws, "doc.txt"), []byte("tampered-doc\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "rogue.txt"), []byte("rogue\n"), 0o600)

	plOut, stderr, code := runSubprocessCLI(t, exePath, "recovery", "plan",
		"--snapshot", snapResp.SnapshotID, "--snapshot-dir", snapDir, "--recovery-dir", recDir,
		"--session", sessResp.SessionID, "--audit", auditPath, "--json")
	if code != 0 {
		t.Fatalf("recovery plan failed (%d): %s", code, stderr)
	}
	var planResp struct {
		PlanID string `json:"plan_id"`
	}
	if err := json.Unmarshal([]byte(plOut), &planResp); err != nil || planResp.PlanID == "" {
		t.Fatalf("decode plan %q: %v", plOut, err)
	}

	if _, stderr, code := runSubprocessCLI(t, exePath, "recovery", "preview",
		"--id", planResp.PlanID, "--snapshot-dir", snapDir, "--recovery-dir", recDir, "--json"); code != 0 {
		t.Fatalf("recovery preview failed (%d): %s", code, stderr)
	}

	reqOut, stderr, code := runSubprocessCLI(t, exePath, "recovery", "request-approval",
		"--id", planResp.PlanID, "--snapshot-dir", snapDir, "--recovery-dir", recDir,
		"--approval-dir", appDir, "--session", sessResp.SessionID, "--policy-digest", "sha256:pol-cli", "--json")
	if code != 0 {
		t.Fatalf("recovery request-approval failed (%d): %s", code, stderr)
	}
	var appResp struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(reqOut), &appResp); err != nil || appResp.RequestID == "" {
		t.Fatalf("decode approval request %q: %v", reqOut, err)
	}

	if _, stderr, code := runSubprocessCLI(t, exePath, "approval", "approve",
		"--id", appResp.RequestID, "--approval-dir", appDir, "--identity-dir", idDir,
		"--issuer", "cap-auth", "--approver", "human-sec", "--audience", "kernveil-recovery", "--json"); code != 0 {
		t.Fatalf("approval approve failed (%d): %s", code, stderr)
	}

	apOut, stderr, code := runSubprocessCLI(t, exePath, "recovery", "apply",
		"--id", planResp.PlanID, "--approval", appResp.RequestID, "--session", sessResp.SessionID,
		"--policy-digest", "sha256:pol-cli", "--identity-dir", idDir, "--approval-dir", appDir,
		"--snapshot-dir", snapDir, "--recovery-dir", recDir, "--audit", auditPath, "--json")
	if code != 0 || !strings.Contains(apOut, "RECOVERED_VERIFIED") {
		t.Fatalf("recovery apply failed (%d): out=%s err=%s", code, apOut, stderr)
	}

	if _, stderr, code := runSubprocessCLI(t, exePath, "recovery", "verify",
		"--id", planResp.PlanID, "--snapshot-dir", snapDir, "--recovery-dir", recDir, "--json"); code != 0 {
		t.Fatalf("recovery verify failed (%d): %s", code, stderr)
	}

	// 5. Audit checkpoint create & verify, incident inspect, evidence export & offline verify!
	if _, stderr, code := runSubprocessCLI(t, exePath, "audit", "checkpoint", "create",
		"--audit", auditPath, "--identity-dir", idDir, "--issuer", "chk-auth", "--out", cpPath, "--json"); code != 0 {
		t.Fatalf("audit checkpoint create failed (%d): %s", code, stderr)
	}
	if _, stderr, code := runSubprocessCLI(t, exePath, "audit", "checkpoint", "verify",
		"--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--json"); code != 0 {
		t.Fatalf("audit checkpoint verify failed (%d): %s", code, stderr)
	}

	incOut, stderr, code := runSubprocessCLI(t, exePath, "incident", "inspect",
		"--audit", auditPath, "--checkpoint", cpPath, "--identity-dir", idDir, "--approval-dir", appDir, "--json")
	if code != 0 || !strings.Contains(incOut, "RECOVERY_VERIFIED") {
		t.Fatalf("incident inspect failed (%d): out=%s err=%s", code, incOut, stderr)
	}

	if _, stderr, code := runSubprocessCLI(t, exePath, "evidence", "export",
		"--audit", auditPath, "--out", bundleDir, "--identity-dir", idDir, "--approval-dir", appDir,
		"--issuer", "ev-auth", "--checkpoint", cpPath, "--json"); code != 0 {
		t.Fatalf("evidence export failed (%d): %s", code, stderr)
	}
	if _, stderr, code := runSubprocessCLI(t, exePath, "evidence", "verify",
		"--bundle", bundleDir, "--identity-dir", idDir, "--json"); code != 0 {
		t.Fatalf("evidence verify failed (%d): %s", code, stderr)
	}
}

func TestVersionCLIUnit(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"version"}, IO{Stdout: &out, Stderr: &errBuf})
	if code != ExitOK || !strings.Contains(out.String(), Version) {
		t.Fatalf("unexpected version output code=%d out=%s", code, out.String())
	}
}
