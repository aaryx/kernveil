package installer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/depgraph"
	"github.com/aaryx/kernveil/internal/installer"
	"github.com/aaryx/kernveil/internal/installplan"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/supplypolicy"
	"github.com/aaryx/kernveil/internal/vuln"
)

func TestMission09_SupplyChainFailureJourneysFailClosedBeforeExec(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	t.Run("tampered_stored_artifact_blocks_pip_execution", func(t *testing.T) {
		pipBin := findPipExecutable(t)
		if pipBin == "" {
			t.Skip("real pip binary not present in this environment")
		}
		dir := t.TempDir()
		proj := filepath.Join(dir, "proj")
		storeDir := filepath.Join(dir, "store")
		_ = os.MkdirAll(proj, 0o755)

		whlName := "kvtamper-1.0.0-py3-none-any.whl"
		whl := buildSyntheticWheel(t, "kvtamper", "1.0.0")
		sum := sha256.Sum256(whl)
		hexSum := hex.EncodeToString(sum[:])

		st, err := artifact.Open(storeDir)
		if err != nil {
			t.Fatal(err)
		}
		dig := artifact.Digest{Algorithm: artifact.AlgorithmSHA256, Hex: hexSum}
		_, storedDig, err := st.Put(bytes.NewReader(whl), artifact.Expected{Digests: []artifact.Digest{dig}})
		if err != nil {
			t.Fatal(err)
		}
		storedPath, err := st.Path(storedDig)
		if err != nil {
			t.Fatal(err)
		}

		// Tamper stored artifact bytes directly on disk -> Store.Verify MUST abort before pip starts!
		_ = os.Chmod(storedPath, 0o600)
		if err := os.WriteFile(storedPath, append(whl, []byte("TAMPER")...), 0o600); err != nil {
			t.Fatal(err)
		}

		reqTxt := []byte("kvtamper==1.0.0 --hash=sha256:" + hexSum + "\n")
		if err := os.WriteFile(filepath.Join(proj, "requirements.txt"), reqTxt, 0o600); err != nil {
			t.Fatal(err)
		}
		pol := supplypolicy.DefaultPolicy()
		pol.MinPackageAgeDays = 0
		pol.RequireCompleteClosure = false
		eng, _ := supplypolicy.New(pol)

		plan, err := installplan.New(installplan.Plan{
			Ecosystem: pkgid.EcosystemPyPI, Operation: installplan.OperationPipInstallHashes,
			TargetDir: proj, InstallInput: "requirements.txt", InstallInputDigest: installplan.InputDigest(reqTxt),
			RootIdentity: pkgid.Identity{
				Ecosystem: pkgid.EcosystemPyPI, CanonicalName: "kvtamper", ExactVersion: "1.0.0",
				ConstraintKind: pkgid.ConstraintExact, SourceKind: pkgid.SourceRegistry, RegistryID: pkgid.RegistryPyPI,
			},
			Graph: depgraph.Graph{
				Ecosystem:    pkgid.EcosystemPyPI,
				Roots:        []string{"pypi/kvtamper==1.0.0"},
				Nodes:        []depgraph.Node{{Ecosystem: pkgid.EcosystemPyPI, Name: "kvtamper", Version: "1.0.0", Source: depgraph.SourceRegistry}},
				Completeness: depgraph.Completeness{PinnedSet: true, Reason: "REQUIREMENTS_PINNED"},
			},
			Artifacts: []installplan.ArtifactRecord{{
				Ecosystem: pkgid.EcosystemPyPI, Name: "kvtamper", Version: "1.0.0",
				Filename: whlName, Kind: "wheel", Digests: []artifact.Digest{dig},
				VerifiedDigest: dig.String(), Status: installplan.VerificationVerified,
			}},
			Verification:  installplan.Verification{MetadataVerified: true, ArtifactDigestVerified: true, PinnedSetComplete: true},
			PolicyVersion: eng.PolicyVersion(), PolicyDigest: eng.PolicyDigest(),
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		j, err := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer j.Close()

		m := &installer.Mediator{
			Plan: plan, Engine: eng, Store: st, Journal: j, Mode: config.ModeGateway,
			Commands: map[string]string{pkgid.EcosystemPyPI: pipBin}, Now: func() time.Time { return now },
		}
		out, _ := m.Apply(context.Background(), installer.Request{PlanDigest: plan.PlanDigest, Confirm: true})
		if out.Authorized || out.Dispatched || out.ReasonCode != installer.CodeDeniedArtifact {
			t.Fatalf("expected CodeDeniedArtifact pre-dispatch abort on tampered wheel, got out=%+v", out)
		}
	})

	t.Run("vuln_unavailable_and_modified_input_fail_closed", func(t *testing.T) {
		f := newFixture(t, now)
		pol := supplypolicy.DefaultPolicy()
		pol.MinPackageAgeDays = 0
		pol.Vulnerabilities.RequireProvider = true
		eng, err := supplypolicy.New(pol)
		if err != nil {
			t.Fatal(err)
		}
		f.engine = eng
		exec := &fakeExecutor{res: installer.Result{ExitCode: 0}}
		m, j, _ := f.mediator(t, exec)
		defer j.Close()

		// 1. Unavailable vulnerability provider MUST fail closed when RequireProvider is enabled.
		m.Plan.Verification.VulnerabilityStatus = string(vuln.StatusUnavailable)
		m.Plan.PolicyDigest = eng.PolicyDigest()
		p, err := installplan.New(m.Plan, now)
		if err != nil {
			t.Fatal(err)
		}
		m.Plan = p
		out, _ := m.Apply(context.Background(), installer.Request{PlanDigest: p.PlanDigest, Confirm: true})
		if out.Authorized || out.Dispatched || exec.calls != 0 || out.ReasonCode != installer.CodeDeniedPolicy {
			t.Fatalf("expected CodeDeniedPolicy on VulnUnavailable, got out=%+v calls=%d", out, exec.calls)
		}

		// 2. Modified lockfile after plan creation MUST fail closed before dispatch.
		m.Plan.Verification.VulnerabilityStatus = string(vuln.StatusNone)
		pClean, err := installplan.New(m.Plan, now)
		if err != nil {
			t.Fatal(err)
		}
		m.Plan = pClean
		if err := os.WriteFile(filepath.Join(f.dir, "package-lock.json"), []byte(`{"tampered":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		out2, _ := m.Apply(context.Background(), installer.Request{PlanDigest: pClean.PlanDigest, Confirm: true})
		if out2.Authorized || out2.Dispatched || exec.calls != 0 {
			t.Fatalf("expected modified lockfile refusal before dispatch, got out=%+v calls=%d", out2, exec.calls)
		}
	})
}
