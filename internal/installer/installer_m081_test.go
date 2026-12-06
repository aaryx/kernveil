package installer_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/depgraph"
	"github.com/aaryx/kernveil/internal/installer"
	"github.com/aaryx/kernveil/internal/installplan"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/provenance"
	"github.com/aaryx/kernveil/internal/sandbox"
	"github.com/aaryx/kernveil/internal/supplypolicy"
	"github.com/aaryx/kernveil/internal/vuln"
)

type countingExecutor struct {
	calls int
}

func (c *countingExecutor) Run(_ context.Context, _ installer.Spec) (installer.Result, error) {
	c.calls++
	return installer.Result{ExitCode: 0}, nil
}

func TestMediatorApply_EnforcesRequireProvenanceAndDenylistFailClosed(t *testing.T) {
	dir := t.TempDir()
	wheelBytes := []byte("fake wheel content")
	sum := sha256.Sum256(wheelBytes)
	hexSum := hex.EncodeToString(sum[:])

	reqContent := []byte("demo-pkg==1.0.0 --hash=sha256:" + hexSum + "\n")
	reqPath := filepath.Join(dir, "requirements.txt")
	if err := os.WriteFile(reqPath, reqContent, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := artifact.Open(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Put(strings.NewReader(string(wheelBytes)), artifact.Expected{
		Digests: []artifact.Digest{{Algorithm: "sha256", Hex: hexSum}},
	}); err != nil {
		t.Fatal(err)
	}

	pol := supplypolicy.DefaultPolicy()
	pol.RequireProvenance = true
	engine, err := supplypolicy.New(pol)
	if err != nil {
		t.Fatal(err)
	}

	g, err := depgraph.ParsePythonRequirements(reqContent, depgraph.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	rootID, err := pkgid.Parse(pkgid.EcosystemPyPI, "demo-pkg==1.0.0", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	plan, err := installplan.New(installplan.Plan{
		Ecosystem:          pkgid.EcosystemPyPI,
		Operation:          installplan.OperationPipInstallHashes,
		TargetDir:          dir,
		InstallInput:       "requirements.txt",
		InstallInputDigest: installplan.InputDigest(reqContent),
		RootIdentity:       rootID,
		Graph:              g,
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem:      pkgid.EcosystemPyPI,
			Name:           "demo-pkg",
			Version:        "1.0.0",
			Filename:       "demo_pkg-1.0.0-py3-none-any.whl",
			Digests:        []artifact.Digest{{Algorithm: "sha256", Hex: hexSum}},
			VerifiedDigest: "sha256:" + hexSum,
			Status:         installplan.VerificationVerified,
		}},
		PolicyVersion: engine.PolicyVersion(),
		PolicyDigest:  engine.PolicyDigest(),
		Verification: installplan.Verification{
			ArtifactDigestVerified: true,
			PinnedSetComplete:      true,
			ProvenanceStatus:       string(provenance.StatusUnsupported),
			VulnerabilityStatus:    string(vuln.StatusUnavailable),
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	j, err := audit.OpenJournal(filepath.Join(dir, "audit", "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	execSpy := &countingExecutor{}
	med := &installer.Mediator{
		Plan:     plan,
		Engine:   engine,
		Journal:  j,
		Store:    store,
		Executor: execSpy,
		Commands: map[string]string{pkgid.EcosystemPyPI: "pip"},
		Now:      func() time.Time { return now },
	}
	out, err := med.Apply(context.Background(), installer.Request{
		PlanDigest: plan.PlanDigest,
		Confirm:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Authorized || out.Dispatched || execSpy.calls != 0 {
		t.Fatalf("SECURITY BUG (D-081-01): Mediator.Apply dispatched unverified provenance plan under RequireProvenance=true! out=%+v calls=%d", out, execSpy.calls)
	}
	if out.ReasonCode != installer.CodeDeniedPolicy || !strings.Contains(out.Explanation, supplypolicy.CodeProvenanceRequired) {
		t.Fatalf("expected CodeDeniedPolicy mentioning PROVENANCE_REQUIRED, got %s (%s)", out.ReasonCode, out.Explanation)
	}

	// Also verify EvaluateGraph rejects denylisted packages in transitive graph.
	polDeny := supplypolicy.DefaultPolicy()
	polDeny.RequireCompleteClosure = false
	polDeny.PackageDenylist = []string{"pypi:demo-pkg"}
	engDeny, err := supplypolicy.New(polDeny)
	if err != nil {
		t.Fatal(err)
	}
	gDec := engDeny.EvaluateGraph(&g, now)
	if gDec.Allowed || gDec.PrimaryReason != supplypolicy.CodePackageDenied {
		t.Fatalf("SECURITY BUG (D-081-01): EvaluateGraph allowed denylisted package! dec=%+v", gDec)
	}

	// Exercise ConfinedRunner fail-closed on unsupported OS and PostVerify / Executor failures.
	if runtime.GOOS != "linux" {
		cr := installer.ConfinedRunner{}
		if _, rerr := cr.Run(context.Background(), installer.Spec{Command: ""}); rerr == nil {
			t.Fatal("expected empty command failure")
		}
		cr2 := installer.ConfinedRunner{Options: installer.SandboxOptions{AuditPath: filepath.Join(dir, "audit", "audit.jsonl")}}
		if _, rerr := cr2.Run(context.Background(), installer.Spec{Command: "pip", Dir: dir}); rerr == nil {
			t.Fatal("expected confined install refusal on non-Linux")
		}
	}

	// PostVerify failure marks Outcome.Verified=false while recording Installed=true honestly.
	polOK := supplypolicy.DefaultPolicy()
	engOK, _ := supplypolicy.New(polOK)
	planOK, _ := installplan.New(installplan.Plan{
		Ecosystem:          pkgid.EcosystemPyPI,
		Operation:          installplan.OperationPipInstallHashes,
		TargetDir:          dir,
		InstallInput:       "requirements.txt",
		InstallInputDigest: installplan.InputDigest(reqContent),
		RootIdentity:       rootID,
		Graph:              g,
		Artifacts:          plan.Artifacts,
		PolicyVersion:      engOK.PolicyVersion(),
		PolicyDigest:       engOK.PolicyDigest(),
		Verification: installplan.Verification{
			ArtifactDigestVerified: true, PinnedSetComplete: true,
		},
	}, now)
	medPV := &installer.Mediator{
		Plan: planOK, Engine: engOK, Journal: j, Store: store,
		Executor: &countingExecutor{}, Commands: map[string]string{pkgid.EcosystemPyPI: "pip"},
		PostVerify: func(_ context.Context, _ installer.Outcome) error {
			return errors.New("post-install verification check failed")
		},
		Now: func() time.Time { return now },
	}
	pvOut, pvErr := medPV.Apply(context.Background(), installer.Request{PlanDigest: planOK.PlanDigest, Confirm: true})
	if pvErr != nil || !pvOut.Installed || pvOut.Verified || pvOut.ReasonCode != installer.CodePostVerifyFailed {
		t.Fatalf("expected PostVerify failure outcome, got err=%v out=%+v", pvErr, pvOut)
	}
	_ = sandbox.ModeConfined
}
