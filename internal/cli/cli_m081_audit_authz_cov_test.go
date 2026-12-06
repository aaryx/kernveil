package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/audit"
)

func TestCLI_M081_IdentityAuditCheckpointSnapshotAndRecoveryEdges(t *testing.T) {
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)

	// 1. identity usage, purpose init, inspect, rotate, revoke, register-key error & happy paths.
	if code, _, _ := runCLIWithIO([]string{"identity"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty identity, got %d", code)
	}
	idDir := filepath.Join(tmp, "identity")
	if code, _, _ := runCLIWithIO([]string{"identity", "init", "--identity-dir", blocker}); code != ExitPolicyDenied && code != ExitRuntimeError {
		t.Fatalf("expected ExitPolicyDenied/ExitRuntimeError on file-as-identity-dir, got %d", code)
	}
	if code, out, _ := runCLIWithIO([]string{"identity", "init", "--identity-dir", idDir, "--issuer", "ops-cp", "--purpose", "audit_checkpoint", "--json"}); code != ExitOK || !strings.Contains(out, `"initialized": true`) {
		t.Fatalf("expected ExitOK purpose init, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "init", "--identity-dir", idDir, "--issuer", "ops-cp", "--purpose", "bad-purpose"}); code != ExitPolicyDenied {
		t.Fatalf("expected ExitPolicyDenied on invalid purpose, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "inspect", "--identity-dir", idDir, "--key-id", "missing-key"}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError inspecting missing key, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "inspect", "--identity-dir", idDir, "--json"}); code != ExitOK {
		t.Fatalf("expected ExitOK inspecting valid idDir JSON, got %d", code)
	}
	corruptIDDir := filepath.Join(tmp, "corrupt-id")
	_ = os.MkdirAll(corruptIDDir, 0o700)
	_ = os.WriteFile(filepath.Join(corruptIDDir, "keyring.json"), []byte("{bad"), 0o600)
	if code, _, _ := runCLIWithIO([]string{"identity", "inspect", "--identity-dir", corruptIDDir}); code != ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError inspecting corrupt keyring dir, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "rotate", "--identity-dir", idDir, "--issuer", "ops-cp", "--json"}); code != ExitOK {
		t.Fatalf("expected ExitOK rotating ops-cp key, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "rotate", "--identity-dir", blocker}); code != ExitPolicyDenied && code != ExitRuntimeError {
		t.Fatalf("expected ExitPolicyDenied/ExitRuntimeError rotating blocker identity-dir, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "revoke"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty identity revoke, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"identity", "register-key"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty identity register-key, got %d", code)
	}

	// 2. audit checkpoint create/verify errors and happy path + --json error formatting.
	if code, _, _ := runCLIWithIO([]string{"audit", "checkpoint"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty audit checkpoint, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "checkpoint", "create"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty checkpoint create, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "checkpoint", "create", "--audit", filepath.Join(tmp, "missing.jsonl"), "--identity-dir", idDir, "--out", filepath.Join(tmp, "cp.json")}); code != ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on missing journal checkpoint create, got %d", code)
	}
	jPath := filepath.Join(tmp, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-1", ActionCategory: "test", TargetIdentity: "t", Decision: "ALLOW", ReasonCode: "OK", Outcome: "SUCCEEDED",
	})
	_ = j.Close()

	cpOut := filepath.Join(tmp, "cp.json")
	if code, out, _ := runCLIWithIO([]string{"audit", "checkpoint", "create", "--audit", jPath, "--identity-dir", idDir, "--issuer", "ops-cp", "--out", cpOut, "--json"}); code != ExitOK || !strings.Contains(out, `"checkpoint_id"`) {
		t.Fatalf("expected ExitOK creating checkpoint JSON, got code=%d out=%q", code, out)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "checkpoint", "verify"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty checkpoint verify, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "checkpoint", "verify", "--audit", jPath, "--checkpoint", cpOut, "--identity-dir", blocker}); code != ExitIntegrityFailed && code != ExitRuntimeError {
		t.Fatalf("expected ExitIntegrityFailed/ExitRuntimeError opening blocker keyring on checkpoint verify, got %d", code)
	}
	// Verify tampered checkpoint with --json -> ExitIntegrityFailed with "valid": false.
	badCP := filepath.Join(tmp, "badcp.json")
	_ = os.WriteFile(badCP, []byte("{bad"), 0o600)
	if code, out, _ := runCLIWithIO([]string{"audit", "checkpoint", "verify", "--audit", jPath, "--checkpoint", badCP, "--identity-dir", idDir, "--json"}); code != ExitIntegrityFailed || !strings.Contains(out, `"valid": false`) {
		t.Fatalf("expected ExitIntegrityFailed JSON on bad checkpoint, got code=%d out=%q", code, out)
	}

	// 3. capability & approval & session CLI error edges.
	if code, _, _ := runCLIWithIO([]string{"capability"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty capability, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"capability", "inspect", "--approval-dir", blocker, "--id", "kvc-1"}); code == ExitOK {
		t.Fatalf("expected non-zero exit on blocker approval-dir in capability inspect, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"approval"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty approval, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"session"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty session, got %d", code)
	}

	// 4. snapshot & recovery missing/invalid arg branches.
	if code, _, _ := runCLIWithIO([]string{"snapshot"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty snapshot, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"snapshot", "verify", "--snapshot-dir", tmp, "--snapshot-id", "missing"}); code == ExitOK {
		t.Fatalf("expected non-zero exit verifying missing snapshot")
	}
	if code, _, _ := runCLIWithIO([]string{"recovery"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty recovery, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"recovery", "preview", "--recovery-dir", tmp, "--plan-id", "kvplan-missing"}); code == ExitOK {
		t.Fatalf("expected non-zero exit previewing missing recovery plan")
	}
	if code, _, _ := runCLIWithIO([]string{"snapshot", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown snapshot cmd, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"snapshot", "diff"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on empty snapshot diff, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"recovery", "bogus"}); code != ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig on unknown recovery cmd, got %d", code)
	}
	if code, _, _ := runCLIWithIO([]string{"audit", "search", "--audit", filepath.Join(tmp, "missing.jsonl")}); code == ExitOK {
		t.Fatalf("expected non-zero exit searching missing journal, got %d", code)
	}
}
