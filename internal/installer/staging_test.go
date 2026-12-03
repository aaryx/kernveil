package installer_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/installplan"
)

func TestStaging_FailClosedOnUnsafeFilenamesAndCorruptStore(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	stageDir := t.TempDir()

	// 1. Traversal filename rejected in both StagePipWheelhouse and StageNPMOfflineCache.
	badPlan := f.plan
	badPlan.Artifacts = []installplan.ArtifactRecord{{
		Ecosystem:      "pypi",
		Name:           "evil",
		Version:        "1.0.0",
		Filename:       "../../evil.whl",
		VerifiedDigest: f.plan.Artifacts[0].VerifiedDigest,
		Status:         installplan.VerificationVerified,
	}}
	if _, err := installer.StagePipWheelhouse(f.store, badPlan, stageDir); err == nil {
		t.Fatal("expected StagePipWheelhouse to reject traversal filename")
	}
	if _, err := installer.StageNPMOfflineCache(f.store, badPlan, stageDir); err == nil {
		t.Fatal("expected StageNPMOfflineCache to reject traversal filename")
	}

	// 2. Non-wheel rejected for binary-only pip staging.
	sdistPlan := badPlan
	sdistPlan.Artifacts[0].Filename = "evil-1.0.0.tar.gz"
	if _, err := installer.StagePipWheelhouse(f.store, sdistPlan, stageDir); err == nil {
		t.Fatal("expected StagePipWheelhouse to reject sdist .tar.gz under binary-only contract")
	}

	// 3. Tampered artifact bytes in Store rejected on OpenVerified before staging!
	d, _ := artifact.ParseDigest(f.plan.Artifacts[0].VerifiedDigest)
	p, err := f.store.Path(d)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	validNamedPlan := f.plan
	validNamedPlan.Artifacts[0].Filename = "ok-1.0.0-py3-none-any.whl"
	if _, err := installer.StagePipWheelhouse(f.store, validNamedPlan, stageDir); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("expected digest mismatch error when store blob corrupted, got %v", err)
	}
	if _, err := installer.StageNPMOfflineCache(f.store, f.plan, stageDir); err == nil {
		t.Fatalf("expected StageNPMOfflineCache to reject corrupted store blob")
	}

	// 4. PipTargetDir escaping TargetDir rejected fail closed.
	outsideTarget := t.TempDir()
	reqBytes := []byte("app==1.0.0 --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	if err := os.WriteFile(filepath.Join(f.dir, "requirements.lock"), reqBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pipPlan := badPlan
	pipPlan.Ecosystem = "pypi"
	pipPlan.Operation = installplan.OperationPipInstallHashes
	pipPlan.InstallInput = "requirements.lock"
	pipPlan.InstallInputDigest = installplan.InputDigest(reqBytes)
	if _, err := installer.BuildSpecWithOptions(pipPlan, f.engine, map[string]string{"pypi": "pip"}, installer.SpecOptions{PipTargetDir: outsideTarget}); err == nil {
		t.Fatal("expected BuildSpecWithOptions to refuse PipTargetDir outside TargetDir")
	}
}
