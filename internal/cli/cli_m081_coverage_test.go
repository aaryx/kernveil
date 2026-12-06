package cli_test

// Mission 08.1 (M081-014) failure-path and human-readable (non-JSON) CLI regressions.
//
// These tests drive the operator-facing text output of the authorization, recovery,
// audit, checkpoint, evidence, incident and sandbox command families end to end in
// disposable directories. Each scenario asserts a security-relevant contract: denied
// operations exit non-zero and leave state untouched, signatures are redacted from
// inspection output, tampered journals are reported as integrity failures, and
// unusable stores fail closed instead of silently succeeding.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/identity"
)

func mustCLI(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	code, out, errOut := execCLI(t, "", args...)
	if code != want {
		t.Fatalf("kernveil %s: exit=%d want=%d\nstdout=%s\nstderr=%s", strings.Join(args, " "), code, want, out, errOut)
	}
	return out, errOut
}

var reKVA = regexp.MustCompile(`kva-[0-9a-f]+`)
var reKVSnap = regexp.MustCompile(`kvsnap-[0-9a-f]+`)
var reKVPlan = regexp.MustCompile(`kvplan-[0-9a-f]+`)
var reKVID = regexp.MustCompile(`kvid-[0-9a-f]+`)
var reKVC = regexp.MustCompile(`kvc-[0-9a-f]+`)

func TestCLI_M081_TextModeIdentityApprovalCapabilityLifecycle(t *testing.T) {
	tmp := t.TempDir()
	idDir := filepath.Join(tmp, "identity")
	appDir := filepath.Join(tmp, "approvals")

	// Empty keyring listing is explicit rather than silent.
	if out, _ := mustCLI(t, cli.ExitOK, "identity", "inspect", "--identity-dir", idDir); !strings.Contains(out, "no keys registered") {
		t.Fatalf("expected empty keyring notice, got %q", out)
	}
	out, _ := mustCLI(t, cli.ExitOK, "identity", "init", "--identity-dir", idDir, "--issuer", "local-operator")
	keyID := reKVID.FindString(out)
	if keyID == "" || !strings.Contains(out, "issuer=local-operator") {
		t.Fatalf("unexpected identity init text: %q", out)
	}
	out, _ = mustCLI(t, cli.ExitOK, "identity", "inspect", "--identity-dir", idDir)
	if !strings.Contains(out, keyID) || !strings.Contains(out, "has_priv=true") {
		t.Fatalf("unexpected key listing: %q", out)
	}
	out, _ = mustCLI(t, cli.ExitOK, "identity", "inspect", "--identity-dir", idDir, "--key-id", keyID)
	if !strings.Contains(out, "KeyID: "+keyID) || strings.Contains(out, "seed") {
		t.Fatalf("unexpected key inspect text (or private material leaked): %q", out)
	}
	if _, errOut := mustCLI(t, cli.ExitRuntimeError, "identity", "inspect", "--identity-dir", idDir, "--key-id", "kvk-doesnotexist"); !strings.Contains(errOut, "inspect key") {
		t.Fatalf("expected unknown key error, got %q", errOut)
	}

	// Register an external trusted public key (text mode, file input) and reject malformed keys.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(tmp, "pub.b64")
	if err := os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "identity", "register-key", "--identity-dir", idDir, "--issuer", "remote-ci", "--pub-file", pubFile); !strings.Contains(out, "issuer=remote-ci") {
		t.Fatalf("unexpected register-key text: %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "identity", "register-key", "--identity-dir", idDir, "--issuer", "remote-ci", "--pub-b64", base64.StdEncoding.EncodeToString([]byte("short")))
	mustCLI(t, cli.ExitRuntimeError, "identity", "register-key", "--identity-dir", idDir, "--issuer", "remote-ci", "--pub-file", filepath.Join(tmp, "missing.b64"))

	// Session lifecycle in text mode.
	out, _ = mustCLI(t, cli.ExitOK, "session", "create", "--identity-dir", idDir, "--principal", "agent-a", "--domain", identity.DomainMCP, "--policy-digest", "sha256:pol-m081")
	sessID := regexp.MustCompile(`kvs-[0-9a-f]+`).FindString(out)
	if sessID == "" || !strings.Contains(out, "authenticated=true") {
		t.Fatalf("unexpected session create text: %q", out)
	}

	// Seed two pending approvals bound to the session.
	appStore, err := approval.Open(appDir, 16)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(target string) string {
		created, cerr := appStore.CreateRequest(approval.CreateInput{
			Principal:     "agent-a",
			SessionID:     sessID,
			Domain:        identity.DomainMCP,
			TargetSummary: target,
			Action: capabilitytoken.ActionSpec{
				Domain: identity.DomainMCP, SessionID: sessID, PolicyDigest: "sha256:pol-m081",
				ServerID: "srv", ToolName: "write_file", Args: map[string]any{"path": target},
			},
			TTL: 10 * time.Minute,
		}, time.Now().UTC())
		if cerr != nil {
			t.Fatal(cerr)
		}
		return created.RequestID
	}
	reqA := mk("./ws/a.txt")
	reqB := mk("./ws/b.txt")

	out, _ = mustCLI(t, cli.ExitOK, "approval", "list", "--approval-dir", appDir)
	if !strings.Contains(out, reqA) || !strings.Contains(out, reqB) || !strings.Contains(out, "PENDING") {
		t.Fatalf("approval list missing pending requests: %q", out)
	}
	out, _ = mustCLI(t, cli.ExitOK, "approval", "inspect", "--approval-dir", appDir, "--id", reqA)
	if !strings.Contains(out, "RequestID: "+reqA) || !strings.Contains(out, "Status: PENDING") {
		t.Fatalf("unexpected approval inspect text: %q", out)
	}
	mustCLI(t, cli.ExitRuntimeError, "approval", "inspect", "--approval-dir", appDir, "--id", "kva-0000000000000000")

	// Self-approval (approver == requesting principal) must be refused fail-closed.
	mustCLI(t, cli.ExitPolicyDenied, "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir, "--id", reqA, "--approver", "agent-a")

	tokenPath := filepath.Join(tmp, "cap.json")
	out, _ = mustCLI(t, cli.ExitOK, "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir, "--id", reqA, "--approver", "human-reviewer", "--out-token", tokenPath)
	capID := reKVC.FindString(out)
	if capID == "" {
		t.Fatalf("unexpected approve text: %q", out)
	}
	if info, err := os.Stat(tokenPath); err != nil || info.Size() == 0 {
		t.Fatalf("token file not written: %v", err)
	}
	// Re-approving a non-pending request is denied.
	mustCLI(t, cli.ExitPolicyDenied, "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir, "--id", reqA, "--approver", "human-reviewer")

	// Capability inspect redacts signature bytes in human output too.
	rawTok, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	var tokFields map[string]any
	if err := json.Unmarshal(rawTok, &tokFields); err != nil {
		t.Fatal(err)
	}
	sig, _ := tokFields["signature_b64"].(string)
	code, out, errOut := execCLI(t, string(rawTok), "capability", "inspect", "--stdin")
	if code != cli.ExitOK || !strings.Contains(out, "Capability: "+capID) {
		t.Fatalf("capability inspect --stdin failed: %d %q %q", code, out, errOut)
	}
	if sig != "" && strings.Contains(out, sig) {
		t.Fatal("capability inspect text output leaked raw signature bytes")
	}
	if out, _ := mustCLI(t, cli.ExitOK, "capability", "verify", "--file", tokenPath, "--identity-dir", idDir, "--approval-dir", appDir); !strings.Contains(out, "VALID SIGNATURE") {
		t.Fatalf("expected VALID SIGNATURE, got %q", out)
	}
	// Corrupt token bytes are an integrity failure, not a crash or acceptance.
	if code, _, _ := execCLI(t, "{\"capability_id\":", "capability", "inspect", "--stdin"); code != cli.ExitIntegrityFailed {
		t.Fatalf("corrupt token: expected integrity failure, got %d", code)
	}
	// Tampered signature must not verify.
	tampered := bytes.Replace(rawTok, []byte(sig), []byte(base64.StdEncoding.EncodeToString(make([]byte, 64))), 1)
	tamperedPath := filepath.Join(tmp, "cap-tampered.json")
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := execCLI(t, "", "capability", "verify", "--file", tamperedPath, "--identity-dir", idDir, "--approval-dir", appDir); code == cli.ExitOK {
		t.Fatal("tampered capability signature verified successfully")
	}

	// Revocation is honoured by subsequent verification.
	if out, _ := mustCLI(t, cli.ExitOK, "capability", "revoke", "--approval-dir", appDir, "--id", capID); !strings.Contains(out, "Revoked capability "+capID) {
		t.Fatalf("unexpected capability revoke text: %q", out)
	}
	if _, errOut := mustCLI(t, cli.ExitPolicyDenied, "capability", "verify", "--file", tokenPath, "--identity-dir", idDir, "--approval-dir", appDir); !strings.Contains(errOut, "REVOKED") {
		t.Fatalf("expected REVOKED rejection, got %q", errOut)
	}

	// Deny path and approval/session/key revocation in text mode.
	mustCLI(t, cli.ExitUsageOrConfig, "approval", "approve", "--id", reqB, "--approver", "x", "--ttl", "not-a-duration", "--approval-dir", appDir, "--identity-dir", idDir)
	if out, _ := mustCLI(t, cli.ExitOK, "approval", "deny", "--approval-dir", appDir, "--id", reqB, "--actor", "human-reviewer"); !strings.Contains(out, "Denied "+reqB) {
		t.Fatalf("unexpected deny text: %q", out)
	}
	mustCLI(t, cli.ExitPolicyDenied, "approval", "deny", "--approval-dir", appDir, "--id", reqB, "--actor", "human-reviewer")
	if out, _ := mustCLI(t, cli.ExitOK, "approval", "revoke", "--approval-dir", appDir, "--kind", "approval", "--id", reqA); !strings.Contains(out, "Revoked approval "+reqA) {
		t.Fatalf("unexpected approval revoke text: %q", out)
	}
	mustCLI(t, cli.ExitRuntimeError, "approval", "revoke", "--approval-dir", appDir, "--kind", "not-a-kind", "--id", reqA)
	if out, _ := mustCLI(t, cli.ExitOK, "session", "revoke", "--identity-dir", idDir, "--approval-dir", appDir, "--id", sessID); !strings.Contains(out, "Revoked session "+sessID) {
		t.Fatalf("unexpected session revoke text: %q", out)
	}
	// Revoking an unknown session is refused.
	mustCLI(t, cli.ExitPolicyDenied, "session", "revoke", "--identity-dir", idDir, "--approval-dir", appDir, "--id", "kvs-000000000000000000000000")

	out, _ = mustCLI(t, cli.ExitOK, "identity", "rotate", "--identity-dir", idDir, "--issuer", "local-operator", "--revoke-previous")
	if !strings.Contains(out, "Rotated issuer=local-operator") || !strings.Contains(out, "revoke_previous=true") {
		t.Fatalf("unexpected rotate text: %q", out)
	}
	newKey := reKVID.FindString(out)
	if out, _ := mustCLI(t, cli.ExitOK, "identity", "revoke", "--identity-dir", idDir, "--approval-dir", appDir, "--key-id", newKey); !strings.Contains(out, "Revoked key "+newKey) {
		t.Fatalf("unexpected identity revoke text: %q", out)
	}
	mustCLI(t, cli.ExitRuntimeError, "identity", "revoke", "--identity-dir", idDir, "--key-id", "kvk-missing")
	// With every local-operator key revoked, approval signing must fail closed.
	reqC := mk("./ws/c.txt")
	mustCLI(t, cli.ExitPolicyDenied, "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir, "--id", reqC, "--approver", "human-reviewer")
	mustCLI(t, cli.ExitPolicyDenied, "session", "create", "--identity-dir", idDir, "--principal", "agent-a")

	if out, _ := mustCLI(t, cli.ExitOK, "approval", "list", "--approval-dir", filepath.Join(tmp, "empty-approvals")); !strings.Contains(out, "no approval requests") {
		t.Fatalf("expected empty approval notice, got %q", out)
	}
}

func TestCLI_M081_UnusableStoresFailClosed(t *testing.T) {
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"identity", "init", "--identity-dir", blocker}, cli.ExitPolicyDenied},
		{[]string{"identity", "rotate", "--identity-dir", blocker}, cli.ExitPolicyDenied},
		{[]string{"identity", "revoke", "--identity-dir", blocker, "--key-id", "kvid-1"}, cli.ExitRuntimeError},
		{[]string{"identity", "register-key", "--identity-dir", blocker, "--issuer", "x", "--pub-b64", pubB64}, cli.ExitPolicyDenied},
		{[]string{"approval", "list", "--approval-dir", blocker}, cli.ExitRuntimeError},
		{[]string{"approval", "inspect", "--approval-dir", blocker, "--id", "kva-1"}, cli.ExitRuntimeError},
		{[]string{"approval", "deny", "--approval-dir", blocker, "--id", "kva-1", "--actor", "h"}, cli.ExitRuntimeError},
		{[]string{"approval", "revoke", "--approval-dir", blocker, "--id", "kva-1"}, cli.ExitRuntimeError},
		{[]string{"approval", "approve", "--identity-dir", blocker, "--approval-dir", blocker, "--id", "kva-1", "--approver", "h"}, cli.ExitRuntimeError},
		{[]string{"capability", "revoke", "--approval-dir", blocker, "--id", "kvc-1"}, cli.ExitRuntimeError},
		{[]string{"session", "create", "--identity-dir", blocker}, cli.ExitPolicyDenied},
		{[]string{"session", "revoke", "--identity-dir", blocker, "--id", "kvs-1"}, cli.ExitPolicyDenied},
		{[]string{"snapshot", "list", "--snapshot-dir", blocker}, cli.ExitRuntimeError},
		{[]string{"snapshot", "create", "--snapshot-dir", blocker, "--root", tmp}, cli.ExitRuntimeError},
		{[]string{"snapshot", "inspect", "--snapshot-dir", blocker, "--id", "kvsnap-1"}, cli.ExitRuntimeError},
		{[]string{"snapshot", "diff", "--snapshot-dir", blocker, "--before", "kvsnap-1"}, cli.ExitRuntimeError},
		{[]string{"recovery", "plan", "--snapshot-dir", blocker, "--snapshot", "kvsnap-1"}, cli.ExitRuntimeError},
		{[]string{"recovery", "inspect", "--snapshot-dir", blocker, "--id", "kvplan-1"}, cli.ExitRuntimeError},
		{[]string{"recovery", "preview", "--snapshot-dir", blocker, "--id", "kvplan-1"}, cli.ExitRuntimeError},
		{[]string{"recovery", "verify", "--snapshot-dir", blocker, "--id", "kvplan-1"}, cli.ExitRuntimeError},
		{[]string{"recovery", "request-approval", "--snapshot-dir", blocker, "--id", "kvplan-1", "--session", "kvs-1", "--policy-digest", "sha256:x"}, cli.ExitRuntimeError},
		{[]string{"recovery", "apply", "--snapshot-dir", blocker, "--id", "kvplan-1", "--approval", "kva-1", "--session", "kvs-1", "--policy-digest", "sha256:x"}, cli.ExitRuntimeError},
		{[]string{"audit", "checkpoint", "create", "--identity-dir", blocker, "--out", filepath.Join(tmp, "cp.json")}, cli.ExitIntegrityFailed},
		{[]string{"audit", "checkpoint", "verify", "--identity-dir", blocker, "--checkpoint", filepath.Join(tmp, "cp.json")}, cli.ExitIntegrityFailed},
		{[]string{"evidence", "export", "--identity-dir", blocker, "--out", filepath.Join(tmp, "bundle")}, cli.ExitRuntimeError},
		{[]string{"evidence", "verify", "--identity-dir", blocker, "--bundle", filepath.Join(tmp, "bundle")}, cli.ExitIntegrityFailed},
		{[]string{"incident", "inspect", "--identity-dir", blocker, "--checkpoint", filepath.Join(tmp, "cp.json")}, cli.ExitIntegrityFailed},
		{[]string{"audit", "rotate", "--audit", filepath.Join(blocker, "audit.jsonl")}, cli.ExitRuntimeError},
	}
	for _, tc := range cases {
		code, out, errOut := execCLI(t, "", tc.args...)
		if code != tc.want && !(runtime.GOOS != "windows" && code == cli.ExitRuntimeError) {
			t.Errorf("kernveil %s: exit=%d want=%d (stderr=%q)", strings.Join(tc.args, " "), code, tc.want, errOut)
		}
		if tc.want != cli.ExitIntegrityFailed && strings.TrimSpace(out) != "" {
			t.Errorf("kernveil %s: unusable store produced stdout %q", strings.Join(tc.args, " "), out)
		}
	}
}

func TestCLI_M081_TextModeSnapshotRecoveryAuditEvidenceLifecycle(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(ws, "src", "main.txt")
	original := []byte("original content\n")
	if err := os.WriteFile(target, original, 0o644); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(tmp, "snapshots")
	recDir := filepath.Join(tmp, "recovery")
	idDir := filepath.Join(tmp, "identity")
	appDir := filepath.Join(tmp, "approvals")
	auditPath := filepath.Join(tmp, "audit", "audit.jsonl")
	const polDigest = "sha256:recovery-pol-m081"

	out, _ := mustCLI(t, cli.ExitOK, "snapshot", "create", "--root", ws, "--snapshot-dir", snapDir, "--label", "pre-agent")
	snapID := reKVSnap.FindString(out)
	if snapID == "" || !strings.Contains(out, "files=1") {
		t.Fatalf("unexpected snapshot create text: %q", out)
	}
	// Enrolling the snapshot store itself as a protected overlap root is refused.
	mustCLI(t, cli.ExitPolicyDenied, "snapshot", "create", "--root", ws, "--snapshot-dir", snapDir, "--protected-dir", ws)
	if out, _ := mustCLI(t, cli.ExitOK, "snapshot", "list", "--snapshot-dir", snapDir); !strings.Contains(out, snapID) {
		t.Fatalf("snapshot list missing %s: %q", snapID, out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "snapshot", "inspect", "--snapshot-dir", snapDir, "--id", snapID); !strings.Contains(out, "verified=false") {
		t.Fatalf("unexpected snapshot inspect text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "snapshot", "verify", "--snapshot-dir", snapDir, "--id", snapID); !strings.Contains(out, "verified=true") {
		t.Fatalf("unexpected snapshot verify text: %q", out)
	}
	mustCLI(t, cli.ExitIntegrityFailed, "snapshot", "verify", "--snapshot-dir", snapDir, "--id", "kvsnap-00000000000000000000000000000000")

	// Simulated agent modification.
	modified := []byte("agent overwrote this file\n")
	if err := os.WriteFile(target, modified, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _ = mustCLI(t, cli.ExitOK, "snapshot", "diff", "--snapshot-dir", snapDir, "--before", snapID)
	if !strings.Contains(out, "Changed: 1") || !strings.Contains(out, "main.txt") {
		t.Fatalf("unexpected live diff text: %q", out)
	}
	mustCLI(t, cli.ExitRuntimeError, "snapshot", "diff", "--snapshot-dir", snapDir, "--before", snapID, "--after", "kvsnap-00000000000000000000000000000000")

	out, _ = mustCLI(t, cli.ExitOK, "recovery", "plan", "--snapshot", snapID, "--snapshot-dir", snapDir, "--recovery-dir", recDir, "--audit", auditPath)
	planID := reKVPlan.FindString(out)
	if planID == "" || !strings.Contains(out, "recoverable=1") {
		t.Fatalf("unexpected recovery plan text: %q", out)
	}
	mustCLI(t, cli.ExitPolicyDenied, "recovery", "plan", "--snapshot", "kvsnap-00000000000000000000000000000000", "--snapshot-dir", snapDir, "--recovery-dir", recDir)
	if out, _ := mustCLI(t, cli.ExitOK, "recovery", "inspect", "--id", planID, "--snapshot-dir", snapDir, "--recovery-dir", recDir); !strings.Contains(out, "Plan: "+planID) {
		t.Fatalf("unexpected recovery inspect text: %q", out)
	}
	mustCLI(t, cli.ExitIntegrityFailed, "recovery", "inspect", "--id", "kvplan-00000000000000000000000000000000", "--snapshot-dir", snapDir, "--recovery-dir", recDir)
	if out, _ := mustCLI(t, cli.ExitOK, "recovery", "preview", "--id", planID, "--snapshot-dir", snapDir, "--recovery-dir", recDir); !strings.Contains(out, "Ready: true") {
		t.Fatalf("unexpected recovery preview text: %q", out)
	}

	// Authorization material for DomainRecovery.
	mustCLI(t, cli.ExitOK, "identity", "init", "--identity-dir", idDir, "--issuer", "local-operator")
	out, _ = mustCLI(t, cli.ExitOK, "session", "create", "--identity-dir", idDir, "--principal", "recovery-agent", "--domain", identity.DomainRecovery, "--policy-digest", polDigest)
	sessID := regexp.MustCompile(`kvs-[0-9a-f]+`).FindString(out)

	// Denied apply (no valid approval) must not modify the workspace.
	mustCLI(t, cli.ExitPolicyDenied, "recovery", "apply", "--id", planID, "--approval", "kva-00000000000000000000000000000000",
		"--session", sessID, "--policy-digest", polDigest, "--snapshot-dir", snapDir, "--recovery-dir", recDir,
		"--identity-dir", idDir, "--approval-dir", appDir, "--audit", auditPath)
	if got, _ := os.ReadFile(target); !bytes.Equal(got, modified) {
		t.Fatalf("denied recovery modified workspace: %q", got)
	}

	out, _ = mustCLI(t, cli.ExitOK, "recovery", "request-approval", "--id", planID, "--session", sessID, "--policy-digest", polDigest,
		"--principal", "recovery-agent", "--snapshot-dir", snapDir, "--recovery-dir", recDir, "--approval-dir", appDir)
	reqID := reKVA.FindString(out)
	if reqID == "" {
		t.Fatalf("unexpected request-approval text: %q", out)
	}
	// Pending (not yet approved) request is still a denial with zero mutation.
	mustCLI(t, cli.ExitPolicyDenied, "recovery", "apply", "--id", planID, "--approval", reqID,
		"--session", sessID, "--policy-digest", polDigest, "--snapshot-dir", snapDir, "--recovery-dir", recDir,
		"--identity-dir", idDir, "--approval-dir", appDir, "--audit", auditPath)
	if got, _ := os.ReadFile(target); !bytes.Equal(got, modified) {
		t.Fatalf("pending-approval recovery modified workspace: %q", got)
	}
	mustCLI(t, cli.ExitOK, "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir, "--id", reqID,
		"--approver", "human-reviewer", "--audience", "kernveil-recovery")
	out, _ = mustCLI(t, cli.ExitOK, "recovery", "apply", "--id", planID, "--approval", reqID,
		"--session", sessID, "--policy-digest", polDigest, "--snapshot-dir", snapDir, "--recovery-dir", recDir,
		"--identity-dir", idDir, "--approval-dir", appDir, "--audit", auditPath)
	if !strings.Contains(out, "verified=true") {
		t.Fatalf("unexpected recovery apply text: %q", out)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, original) {
		t.Fatalf("recovery did not restore original content: %q", got)
	}
	// The single-use approval cannot be replayed.
	mustCLI(t, cli.ExitPolicyDenied, "recovery", "apply", "--id", planID, "--approval", reqID,
		"--session", sessID, "--policy-digest", polDigest, "--snapshot-dir", snapDir, "--recovery-dir", recDir,
		"--identity-dir", idDir, "--approval-dir", appDir, "--audit", auditPath)
	if out, _ := mustCLI(t, cli.ExitOK, "recovery", "verify", "--id", planID, "--snapshot-dir", snapDir, "--recovery-dir", recDir); !strings.Contains(out, "VERIFIED recovery state") {
		t.Fatalf("unexpected recovery verify text: %q", out)
	}
	// Post-recovery drift is detected by verify and preview.
	if err := os.WriteFile(target, []byte("drift after recovery\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustCLI(t, cli.ExitIntegrityFailed, "recovery", "verify", "--id", planID, "--snapshot-dir", snapDir, "--recovery-dir", recDir)
	if out, _ := mustCLI(t, cli.ExitPolicyDenied, "recovery", "preview", "--id", planID, "--snapshot-dir", snapDir, "--recovery-dir", recDir); !strings.Contains(out, "CONFLICT") {
		t.Fatalf("expected conflict in preview after drift, got %q", out)
	}

	// Audit journal inspection in text mode.
	out, _ = mustCLI(t, cli.ExitOK, "audit", "list", "--audit", auditPath, "--limit", "0")
	if !strings.Contains(out, "RECOVERY_PLAN_CREATED") || !strings.Contains(out, "RECOVERY_VERIFIED") {
		t.Fatalf("audit list missing recovery lifecycle records: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "audit", "verify", "--audit", auditPath); !strings.Contains(out, "Valid: true") {
		t.Fatalf("unexpected audit verify text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "audit", "search", "--audit", auditPath, "--plan", planID, "--decision", "DENY"); !strings.Contains(out, "decision=DENY") {
		t.Fatalf("expected denied recovery attempts in search, got %q", out)
	}

	// Signed checkpoint, evidence bundle and incident reconstruction (text mode).
	mustCLI(t, cli.ExitOK, "identity", "init", "--identity-dir", idDir, "--issuer", "audit-checkpoint-authority", "--purpose", "audit_checkpoint")
	mustCLI(t, cli.ExitOK, "identity", "init", "--identity-dir", idDir, "--issuer", "evidence-authority", "--purpose", "evidence")
	cpPath := filepath.Join(tmp, "checkpoint.json")
	if out, _ := mustCLI(t, cli.ExitOK, "audit", "checkpoint", "create", "--audit", auditPath, "--identity-dir", idDir, "--out", cpPath); !strings.Contains(out, "Created checkpoint") {
		t.Fatalf("unexpected checkpoint create text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "audit", "checkpoint", "verify", "--audit", auditPath, "--identity-dir", idDir, "--checkpoint", cpPath); !strings.Contains(out, "Valid: true") {
		t.Fatalf("unexpected checkpoint verify text: %q", out)
	}
	// A checkpoint signed by a key absent from the verifier's keyring is rejected.
	mustCLI(t, cli.ExitIntegrityFailed, "audit", "checkpoint", "verify", "--audit", auditPath, "--identity-dir", filepath.Join(tmp, "other-identity"), "--checkpoint", cpPath)
	if out, _ := mustCLI(t, cli.ExitOK, "incident", "inspect", "--audit", auditPath, "--identity-dir", idDir, "--approval-dir", appDir, "--checkpoint", cpPath); strings.TrimSpace(out) == "" {
		t.Fatal("incident inspect produced no report")
	}
	if out, _ := mustCLI(t, cli.ExitOK, "incident", "timeline", "--audit", auditPath, "--identity-dir", idDir, "--approval-dir", appDir, "--plan", planID); strings.TrimSpace(out) == "" {
		t.Fatal("incident timeline produced no output")
	}
	bundleDir := filepath.Join(tmp, "bundle")
	if out, _ := mustCLI(t, cli.ExitOK, "evidence", "export", "--audit", auditPath, "--out", bundleDir, "--identity-dir", idDir, "--approval-dir", appDir, "--checkpoint", cpPath); !strings.Contains(out, "Exported evidence bundle") {
		t.Fatalf("unexpected evidence export text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "evidence", "inspect", "--bundle", bundleDir); !strings.Contains(out, "Bundle: ") {
		t.Fatalf("unexpected evidence inspect text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "evidence", "verify", "--bundle", bundleDir, "--identity-dir", idDir); !strings.Contains(out, "VERIFIED evidence bundle") {
		t.Fatalf("unexpected evidence verify text: %q", out)
	}
	// Tampering with any bundle file breaks offline verification.
	entries, err := os.ReadDir(bundleDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			p := filepath.Join(bundleDir, e.Name())
			raw, _ := os.ReadFile(p)
			_ = os.WriteFile(p, append(raw, []byte("{\"forged\":true}\n")...), 0o600)
			break
		}
	}
	mustCLI(t, cli.ExitIntegrityFailed, "evidence", "verify", "--bundle", bundleDir, "--identity-dir", idDir)
	mustCLI(t, cli.ExitIntegrityFailed, "evidence", "inspect", "--bundle", filepath.Join(tmp, "no-bundle"))

	// Tampered copy of the journal is reported as an integrity failure by audit verify.
	rawJournal, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tamperedJournal := filepath.Join(tmp, "tampered.jsonl")
	forged := bytes.Replace(rawJournal, []byte("RECOVERY_VERIFIED"), []byte("RECOVERY_FORGEDXX"), 1)
	if err := os.WriteFile(tamperedJournal, forged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut := mustCLI(t, cli.ExitIntegrityFailed, "audit", "verify", "--audit", tamperedJournal); !strings.Contains(errOut, "Integrity error") {
		t.Fatalf("expected integrity error, got %q", errOut)
	}
	mustCLI(t, cli.ExitIntegrityFailed, "audit", "checkpoint", "verify", "--audit", tamperedJournal, "--identity-dir", idDir, "--checkpoint", cpPath)
	mustCLI(t, cli.ExitIntegrityFailed, "incident", "inspect", "--audit", tamperedJournal, "--identity-dir", idDir, "--checkpoint", cpPath)
	mustCLI(t, cli.ExitIntegrityFailed, "audit", "search", "--audit", tamperedJournal)

	// Rotation produces an archived segment and keeps the active chain verifiable.
	if out, _ := mustCLI(t, cli.ExitOK, "audit", "rotate", "--audit", auditPath, "--reason", "m081-test"); !strings.Contains(out, "Rotated journal") {
		t.Fatalf("unexpected rotate text: %q", out)
	}
	mustCLI(t, cli.ExitOK, "audit", "verify", "--audit", auditPath)
}

func TestCLI_M081_TextModeSandboxPolicyAndSessions(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	profPath := filepath.Join(tmp, "profile.json")
	code, out, errOut := execCLI(t, "", "sandbox", "init", "--workspace", ws, "--writable", "out", "--executable", exe, "--output", profPath)
	if code != cli.ExitOK {
		t.Skipf("strict profile generation unavailable for this host path layout: %d %s %s", code, out, errOut)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "sandbox", "validate", "--profile", profPath); !strings.HasPrefix(out, "VALID:") {
		t.Fatalf("unexpected validate text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "sandbox", "explain", "--profile", profPath); !strings.Contains(out, "Enforced controls:") || !strings.Contains(out, "Platform:") {
		t.Fatalf("unexpected explain text: %q", out)
	}
	// Host-context check: an audit journal inside a writable root must be rejected.
	auditInside := filepath.Join(ws, "out", "audit.jsonl")
	if _, errOut := mustCLI(t, cli.ExitUsageOrConfig, "sandbox", "validate", "--profile", profPath, "--audit", auditInside); !strings.Contains(errOut, "INVALID") {
		t.Fatalf("expected INVALID for audit overlap, got %q", errOut)
	}
	// Malformed profile JSON is rejected by every consumer.
	badProf := filepath.Join(tmp, "bad.json")
	_ = os.WriteFile(badProf, []byte(`{"schema_version":1,"unknown_field":true}`), 0o600)
	mustCLI(t, cli.ExitUsageOrConfig, "sandbox", "validate", "--profile", badProf)
	mustCLI(t, cli.ExitUsageOrConfig, "sandbox", "explain", "--profile", badProf)
	mustCLI(t, cli.ExitUsageOrConfig, "run", "--profile", badProf, "--", exe)
	mustCLI(t, cli.ExitUsageOrConfig, "run", "--profile", profPath, "--timeout", "999999", "--", exe)

	// Doctor text output is always produced; exit code reflects confinement support.
	code, out, _ = execCLI(t, "", "sandbox", "doctor")
	if !strings.Contains(out, "Landlock: ABI") || (code != cli.ExitOK && code != cli.ExitUsageOrConfig) {
		t.Fatalf("unexpected doctor output: %d %q", code, out)
	}

	// Session records: empty listing, missing record, stop on missing record.
	stateDir := filepath.Join(tmp, "sessions")
	if out, _ := mustCLI(t, cli.ExitOK, "session", "list", "--state-dir", stateDir); !strings.Contains(out, "no recorded sessions") {
		t.Fatalf("expected empty session notice, got %q", out)
	}
	mustCLI(t, cli.ExitRuntimeError, "session", "inspect", "--state-dir", stateDir, "--id", "kvsb-missing")
	mustCLI(t, cli.ExitPolicyDenied, "session", "stop", "--state-dir", stateDir, "--id", "kvsb-missing")

	// Policy validate/explain text output, including a deny decision with an explanation.
	cfgPath := filepath.Join(tmp, "kernveil.json")
	mustCLI(t, cli.ExitOK, "init", "--output", cfgPath)
	if out, _ := mustCLI(t, cli.ExitOK, "policy", "validate", "--config", cfgPath); !strings.HasPrefix(out, "VALID:") {
		t.Fatalf("unexpected policy validate text: %q", out)
	}
	if out, _ := mustCLI(t, cli.ExitOK, "policy", "explain", "--config", cfgPath, "--tool", "definitely_not_allowed_tool"); !strings.Contains(out, "Decision:") || !strings.Contains(out, "allowed=false") {
		t.Fatalf("expected default-deny explanation, got %q", out)
	}
	mustCLI(t, cli.ExitUsageOrConfig, "policy", "explain", "--config", cfgPath, "--tool", "x", "--args", "{not json")
	mustCLI(t, cli.ExitUsageOrConfig, "policy", "explain", "--config", badProf, "--tool", "x")
	if _, errOut := mustCLI(t, cli.ExitUsageOrConfig, "policy", "validate", "--config", badProf); !strings.Contains(errOut, "INVALID") {
		t.Fatalf("expected INVALID policy, got %q", errOut)
	}
}
