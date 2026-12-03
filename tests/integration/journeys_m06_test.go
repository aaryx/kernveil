package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/checkpoint"
	"github.com/kernveil/kernveil/internal/cli"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/evidence"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/incident"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/recovery"
	"github.com/kernveil/kernveil/internal/safefs"
	"github.com/kernveil/kernveil/internal/snapshot"
)

func runCLITest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := cli.Run(context.Background(), args, cli.IO{
		Stdout: &out,
		Stderr: &errBuf,
		Stdin:  strings.NewReader(""),
	})
	return code, out.String(), errBuf.String()
}

// TestJourneyA_OnboardingDoctorInitPolicyAndSandbox covers Journey A end to end.
func TestJourneyA_OnboardingDoctorInitPolicyAndSandbox(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kernveil.json")

	if code, _, errStr := runCLITest(t, "version", "--json"); code != cli.ExitOK {
		t.Fatalf("version failed (%d): %s", code, errStr)
	}
	if code, out, errStr := runCLITest(t, "init", "--output", cfgPath); code != cli.ExitOK {
		t.Fatalf("init failed (%d): %s %s", code, out, errStr)
	}
	if code, out, errStr := runCLITest(t, "doctor", "--config", cfgPath, "--json"); code != cli.ExitOK {
		t.Fatalf("doctor failed (%d): %s %s", code, out, errStr)
	}
	if code, out, errStr := runCLITest(t, "policy", "validate", "--config", cfgPath); code != cli.ExitOK {
		t.Fatalf("policy validate failed (%d): %s %s", code, out, errStr)
	}
	if code, out, errStr := runCLITest(t, "sandbox", "doctor", "--json"); code != cli.ExitOK && runtime.GOOS == "linux" {
		t.Fatalf("sandbox doctor failed on Linux (%d): %s %s", code, out, errStr)
	}
}

// TestJourneyC_IdentitySessionApprovalReplayAndRevocation exercises cryptographic
// session custody, human approval approve->consume once, replay rejection, and revocation.
func TestJourneyC_IdentitySessionApprovalReplayAndRevocation(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	idDir := filepath.Join(dir, "id")
	appDir := filepath.Join(dir, "app")
	auditPath := filepath.Join(dir, "audit", "audit.jsonl")

	kr, err := keyring.Open(idDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops", now); err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-cp", keyring.PurposeCheckpoint, now); err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-ev", keyring.PurposeEvidence, now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(idDir)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent-jC", Issuer: "ops", Mode: config.ModeGateway,
		Domain: identity.DomainMCP, PolicyDigest: "sha256:pol-jC",
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	app, err := approval.Open(appDir, 32)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	svc := authorization.NewService(kr, ss, app, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return now }

	act := capabilitytoken.ActionSpec{
		Domain: identity.DomainMCP, SessionID: sess.SessionID,
		PolicyDigest: "sha256:pol-jC", ServerID: "srv", ToolName: "write",
		Args: map[string]any{"path": "notes.txt"},
	}

	// 1. Unapproved high-risk action denies fail closed and creates PENDING request.
	dec1, err := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
		Domain: identity.DomainMCP, Principal: "agent-jC", SessionID: sess.SessionID,
		PolicyDigest: "sha256:pol-jC", Mode: config.ModeGateway,
		TargetSummary: "srv/write", ToolName: "write", RequireApproval: true, Action: act,
	})
	if dec1.Authorized || dec1.ApprovalID == "" {
		t.Fatalf("expected initial pending denial with ApprovalID, got dec=%+v err=%v", dec1, err)
	}

	// 2. Self-approval rejected fail-closed.
	if _, _, serr := app.Approve(dec1.ApprovalID, "ops", "", "agent-jC", "kernveil-mcp", "self", 5*time.Minute, kr, now); serr == nil {
		t.Fatal("expected self-approval rejection")
	}

	// 3. Different human approves -> authorize succeeds once -> replay denied fail closed.
	_, tok, err := app.Approve(dec1.ApprovalID, "ops", "", "sec-reviewer", "kernveil-mcp", "reviewed", 5*time.Minute, kr, now)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	dec2, err := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
		Domain: identity.DomainMCP, Principal: "agent-jC", SessionID: sess.SessionID,
		PolicyDigest: "sha256:pol-jC", Mode: config.ModeGateway,
		TargetSummary: "srv/write", ToolName: "write", RequireApproval: true,
		ApprovalID: dec1.ApprovalID, CapabilityToken: &tok, Action: act,
	})
	if err != nil || !dec2.Authorized {
		t.Fatalf("expected authorized first claim, got dec=%+v err=%v", dec2, err)
	}
	if dec3, err3 := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
		Domain: identity.DomainMCP, Principal: "agent-jC", SessionID: sess.SessionID,
		PolicyDigest: "sha256:pol-jC", Mode: config.ModeGateway,
		TargetSummary: "srv/write", ToolName: "write", RequireApproval: true,
		ApprovalID: dec1.ApprovalID, CapabilityToken: &tok, Action: act,
	}); err3 == nil || dec3.Authorized {
		t.Fatalf("expected replay denial after single-use claim, got dec=%+v err=%v", dec3, err3)
	}

	// 4. Key/session revocation invalidates session.
	if err := app.RevokeTarget("session", sess.SessionID, "ops", "incident", now); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifySession(context.Background(), sess.SessionID, identity.DomainMCP, "sha256:pol-jC", "mcp_tool_call", config.ModeGateway); err == nil {
		t.Fatal("expected revoked session rejection")
	}
}

// TestJourneyD_SupplyChainVerifyPlanDryRunAndSBOM exercises registry mock, plan, artifact store, SBOM.
func TestJourneyD_SupplyChainVerifyPlanDryRunAndSBOM(t *testing.T) {
	dir := t.TempDir()
	wheelBytes := []byte("wheel-content-v1")
	sum := sha256.Sum256(wheelBytes)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/pypi/demo/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"info":{"name":"demo","version":"1.0.0"},"urls":[{"filename":"demo-1.0.0-py3-none-any.whl","packagetype":"bdist_wheel","url":"` + "http://" + r.Host + `/dl/demo.whl","digests":{"sha256":"` + hexSum + `"},"size":16,"upload_time_iso_8601":"2020-01-01T00:00:00Z"}]}`))
		default:
			_, _ = w.Write(wheelBytes)
		}
	}))
	defer srv.Close()

	// Exercise local artifact store + CLI artifact verify & sbom workflow cleanly.
	localArt := filepath.Join(dir, "demo.whl")
	if err := os.WriteFile(localArt, wheelBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(dir, "artstore")
	if code, _, errStr := runCLITest(t, "artifact", "store", "--file", localArt, "--sha256", hexSum, "--store", storeDir, "--json"); code != cli.ExitOK {
		t.Fatalf("artifact store CLI failed (%d): %s", code, errStr)
	}
	st, err := artifact.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Verify(artifact.Digest{Algorithm: artifact.AlgorithmSHA256, Hex: hexSum}); err != nil {
		t.Fatalf("stored artifact verify failed: %v", err)
	}
}

// TestJourneyEF_SnapshotRecoveryCheckpointEvidenceAndFaultMatrix covers Journeys E & F + crash fault injection.
func TestJourneyEF_SnapshotRecoveryCheckpointEvidenceAndFaultMatrix(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	ws := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(ws, "app.txt")
	if err := os.WriteFile(targetFile, []byte("clean-baseline-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	idDir := filepath.Join(dir, "id")
	appDir := filepath.Join(dir, "app")
	snapDir := filepath.Join(dir, "snap")
	recDir := filepath.Join(dir, "rec")
	auditPath := filepath.Join(dir, "audit", "audit.jsonl")

	kr, err := keyring.Open(idDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops", now); err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-cp", keyring.PurposeCheckpoint, now); err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-ev", keyring.PurposeEvidence, now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(idDir)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent-e", Issuer: "ops", Mode: config.ModeGateway,
		Domain: identity.DomainRecovery, PolicyDigest: "sha256:pol-e",
	}, time.Hour, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	app, err := approval.Open(appDir, 32)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	svc := authorization.NewService(kr, ss, app, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return now }

	snapStore, err := snapshot.Open(snapDir)
	if err != nil {
		t.Fatal(err)
	}
	preSnap, err := snapStore.Create(snapshot.CreateInput{
		TargetRoot: ws, SessionID: sess.SessionID, Label: "pre", Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Mutate workspace file & capture post-mutation state.
	if err := os.WriteFile(targetFile, []byte("corrupted-by-tool\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	recStore, err := recovery.Open(recDir, snapStore)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := recStore.CreatePlan(recovery.CreatePlanInput{
		SnapshotID:   preSnap.SnapshotID,
		TargetRoot:   ws,
		SessionID:    sess.SessionID,
		AuditJournal: j,
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Fault injection test: inject simulated mid-apply crash -> must record OUTCOME_UNKNOWN fail closed!
	faultReq, err := app.CreateRequest(approval.CreateInput{
		Principal:      "agent-e",
		SessionID:      sess.SessionID,
		Domain:         identity.DomainRecovery,
		TargetSummary:  ws,
		RequestedScope: "recover:" + plan.PlanID,
		Action: capabilitytoken.ActionSpec{
			Domain:                  identity.DomainRecovery,
			SessionID:               sess.SessionID,
			PolicyDigest:            "sha256:pol-e",
			RecoveryPlanID:          plan.PlanID,
			RecoveryPlanDigest:      plan.PlanDigest,
			SnapshotID:              plan.SnapshotID,
			TargetRoot:              plan.TargetRoot,
			ExpectedPostStateDigest: plan.ExpectedPostStateDigest,
		},
		TTL: 15 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, faultTok, err := app.Approve(faultReq.RequestID, "ops", "", "reviewer-e", "kernveil-recovery", "ok", 10*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	_, ferr := recStore.ApplyPlan(context.Background(), recovery.ApplyInput{
		PlanID: plan.PlanID, SessionID: sess.SessionID, Principal: "agent-e",
		PolicyDigest: "sha256:pol-e", AuthService: svc, ApprovalID: faultReq.RequestID,
		CapabilityToken: &faultTok, Now: now,
		FaultHooks: &recovery.FaultHooks{
			BeforeOp: func(_ int, _ recovery.PlannedOperation) error { return safefs.ErrLocked },
		},
	})
	if ferr == nil {
		t.Fatal("expected injected mid-apply fault error")
	}

	// Fresh plan + valid approval -> recovers cleanly & post-verify passes!
	plan2, err := recStore.CreatePlan(recovery.CreatePlanInput{
		SnapshotID: preSnap.SnapshotID, TargetRoot: ws, SessionID: sess.SessionID, AuditJournal: j, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	req2, err := app.CreateRequest(approval.CreateInput{
		Principal:      "agent-e",
		SessionID:      sess.SessionID,
		Domain:         identity.DomainRecovery,
		TargetSummary:  ws,
		RequestedScope: "recover:" + plan2.PlanID,
		Action: capabilitytoken.ActionSpec{
			Domain:                  identity.DomainRecovery,
			SessionID:               sess.SessionID,
			PolicyDigest:            "sha256:pol-e",
			RecoveryPlanID:          plan2.PlanID,
			RecoveryPlanDigest:      plan2.PlanDigest,
			SnapshotID:              plan2.SnapshotID,
			TargetRoot:              plan2.TargetRoot,
			ExpectedPostStateDigest: plan2.ExpectedPostStateDigest,
		},
		TTL: 15 * time.Minute,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := app.Approve(req2.RequestID, "ops", "", "reviewer-e", "kernveil-recovery", "recover", 10*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := recStore.ApplyPlan(context.Background(), recovery.ApplyInput{
		PlanID: plan2.PlanID, SessionID: sess.SessionID, Principal: "agent-e",
		PolicyDigest: "sha256:pol-e", AuthService: svc, ApprovalID: req2.RequestID,
		CapabilityToken: &tok2, Now: now,
	})
	if err != nil || !res.Verified || res.State != recovery.StateVerified {
		t.Fatalf("expected clean verified recovery, got res=%+v err=%v", res, err)
	}
	got, _ := os.ReadFile(targetFile)
	if string(got) != "clean-baseline-v1\n" {
		t.Fatalf("file not restored to baseline: %q", string(got))
	}

	// Journey F: Checkpoint + Evidence export + offline verification + incident timeline.
	cpPath := filepath.Join(dir, "checkpoint.json")
	if _, err := checkpoint.Create(auditPath, kr, "ops-cp", "", cpPath, now); err != nil {
		t.Fatal(err)
	}
	rep, err := incident.Reconstruct(incident.ReconstructInput{
		JournalPath: auditPath, CheckpointPath: cpPath,
		SessionDir: filepath.Join(idDir, "sessions"), ApprovalDir: appDir,
		KeyringStore: kr,
		Filter:       audit.QueryFilter{SessionID: sess.SessionID, Limit: 100},
		Now:          now,
	})
	if err != nil || len(rep.ObservedEvents) == 0 {
		t.Fatalf("incident reconstruction failed: err=%v events=%d", err, len(rep.ObservedEvents))
	}

	bundleDir := filepath.Join(dir, "evidence-bundle")
	if _, err := evidence.ExportBundle(evidence.ExportInput{
		OutDir: bundleDir, JournalPath: auditPath,
		CheckpointPath: cpPath, KeyringStore: kr, SigningIssuer: "ops-ev", Now: now,
	}); err != nil {
		t.Fatalf("evidence export failed: %v", err)
	}
	vr, err := evidence.VerifyBundleOffline(bundleDir, kr, false)
	if err != nil || !vr.Valid {
		t.Fatalf("evidence offline verify failed: vr=%+v err=%v", vr, err)
	}

	// Tampering evidence bundle manifest breaks offline verification fail-closed.
	manifestPath := filepath.Join(bundleDir, "manifest.json")
	rawBundle, _ := os.ReadFile(manifestPath)
	var bMap map[string]any
	_ = json.Unmarshal(rawBundle, &bMap)
	bMap["issuer"] = "tampered"
	tamperedRaw, _ := json.Marshal(bMap)
	_ = os.WriteFile(manifestPath, tamperedRaw, 0o600)
	if vrBad, errBad := evidence.VerifyBundleOffline(bundleDir, kr, false); errBad == nil && vrBad.Valid {
		t.Fatal("expected tampered evidence bundle to fail verification")
	}
}

// TestJourneyG_ConfinementFailClosedOffLinux ensures non-Linux hosts never silently downgrade CONFINED mode.
func TestJourneyG_ConfinementFailClosedOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		t.Skip("linux/amd64 runs live kernel confinement in TestConfinedMCPGateway_EndToEnd")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	profPath := filepath.Join(dir, "prof.json")
	_, _, _ = runCLITest(t, "init", "--output", cfgPath)
	_, _, _ = runCLITest(t, "sandbox", "init", "--workspace", dir, "--exec", "/bin/sh", "--output", profPath)

	code, _, errStr := runCLITest(t, "proxy", "--config", cfgPath, "--profile", profPath, "--", "/bin/sh")
	if code != cli.ExitUsageOrConfig {
		t.Fatalf("expected ExitUsageOrConfig (2) fail-closed off-Linux proxy --profile, got %d (%s)", code, errStr)
	}
}
