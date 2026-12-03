package installer_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/supplypolicy"
)

func TestBuildSpec_StrictOfflineAndNoSymlinkSwap(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)

	// 1. npm ci must pass --offline (never --prefer-offline).
	spec, err := installer.BuildSpec(f.plan, f.engine, map[string]string{pkgid.EcosystemNPM: "npm"})
	if err != nil {
		t.Fatalf("BuildSpec npm: %v", err)
	}
	if !containsArg(spec.Args, "--offline") {
		t.Fatalf("npm ci must pass --offline, got args=%v", spec.Args)
	}
	if containsArg(spec.Args, "--prefer-offline") {
		t.Fatalf("npm ci must not use soft --prefer-offline fallback, got args=%v", spec.Args)
	}

	// 2. pip must pass --no-index alongside --require-hashes.
	reqBytes := []byte("app==1.0.0 --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	reqPath := filepath.Join(f.dir, "requirements.lock")
	if err := os.WriteFile(reqPath, reqBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pipPlan := installplan.Plan{
		Ecosystem:          pkgid.EcosystemPyPI,
		Operation:          installplan.OperationPipInstallHashes,
		TargetDir:          f.dir,
		InstallInput:       "requirements.lock",
		InstallInputDigest: installplan.InputDigest(reqBytes),
		PolicyVersion:      f.engine.PolicyVersion(),
		PolicyDigest:       f.engine.PolicyDigest(),
		RootIdentity: pkgid.Identity{
			Ecosystem: pkgid.EcosystemPyPI, CanonicalName: "app", ExactVersion: "1.0.0",
			ConstraintKind: pkgid.ConstraintExact, SourceKind: pkgid.SourceRegistry, RegistryID: "pypi",
		},
		Graph: depgraph.Graph{
			Ecosystem:    pkgid.EcosystemPyPI,
			Nodes:        []depgraph.Node{{Ecosystem: pkgid.EcosystemPyPI, Name: "app", Version: "1.0.0", Source: depgraph.SourceRegistry}},
			Completeness: depgraph.Completeness{PinnedSet: true, Reason: "REQUIREMENTS_FILE_HAS_NO_EDGE_INFORMATION"},
		},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem:      pkgid.EcosystemPyPI,
			Name:           "app",
			Version:        "1.0.0",
			Filename:       "app-1.0.0-py3-none-any.whl",
			Digests:        []artifact.Digest{f.plan.Artifacts[0].Digests[0]},
			VerifiedDigest: f.plan.Artifacts[0].VerifiedDigest,
			Status:         installplan.VerificationVerified,
		}},
		Verification: installplan.Verification{ArtifactDigestVerified: true, PinnedSetComplete: true},
	}
	pipPlan, err = installplan.New(pipPlan, now)
	if err != nil {
		t.Fatal(err)
	}
	pipSpec, err := installer.BuildSpec(pipPlan, f.engine, map[string]string{pkgid.EcosystemPyPI: "pip"})
	if err != nil {
		t.Fatalf("BuildSpec pip: %v", err)
	}
	if !containsArg(pipSpec.Args, "--no-index") {
		t.Fatalf("pip install must pass --no-index, got args=%v", pipSpec.Args)
	}

	// 3. Replacing InstallInput inside TargetDir with a symlink must fail closed even if bytes match.
	outside := filepath.Join(t.TempDir(), "outside-lock.json")
	lockBytes, err := os.ReadFile(filepath.Join(f.dir, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, lockBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(f.dir, "package-lock.json")
	_ = os.Remove(lockPath)
	if err := os.Symlink(outside, lockPath); err != nil {
		t.Skipf("symlinks unavailable in this environment: %v", err)
	}
	eng, _ := supplypolicy.New(supplypolicy.DefaultPolicy())
	if _, err := installer.BuildSpec(f.plan, eng, map[string]string{pkgid.EcosystemNPM: "npm"}); err == nil {
		t.Fatal("expected symlinked InstallInput to fail closed in BuildSpec")
	}
}
