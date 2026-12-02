//go:build linux && amd64

package installer_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/sandbox"
	"github.com/kernveil/kernveil/internal/supplypolicy"
)

func TestMediator_RealConfinedRunnerOnLinux(t *testing.T) {
	caps := sandbox.DetectCapabilities()
	if !caps.Supported() {
		t.Skipf("CONFINED mode unsupported on this host: %s", strings.Join(caps.Missing, ", "))
	}

	echoPath := "/bin/echo"
	echoResolved, err := filepath.EvalSymlinks(echoPath)
	if err != nil {
		t.Skipf("/bin/echo unavailable: %v", err)
	}

	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	_ = os.Chmod(base, 0o777)
	if parent := filepath.Dir(base); parent != base {
		_ = os.Chmod(parent, 0o777)
	}

	targetDir := filepath.Join(base, "target")
	nodeMods := filepath.Join(targetDir, "node_modules")
	_ = os.MkdirAll(nodeMods, 0o777)
	_ = os.Chmod(targetDir, 0o777)
	_ = os.Chmod(nodeMods, 0o777)

	storeDir := filepath.Join(base, "store")
	st, err := artifact.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic-verified-tarball")
	sum := sha256.Sum256(payload)
	dig := artifact.Digest{Algorithm: "sha256", Hex: hex.EncodeToString(sum[:])}
	_, addr, err := st.Put(strings.NewReader(string(payload)), artifact.Expected{Digests: []artifact.Digest{dig}})
	if err != nil {
		t.Fatal(err)
	}

	lockBytes := []byte(`{"lockfileVersion":3}`)
	if err := os.WriteFile(filepath.Join(targetDir, "package-lock.json"), lockBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	root, _ := pkgid.Parse("npm", "app@1.0.0", pkgid.Options{})
	eng, _ := supplypolicy.New(supplypolicy.DefaultPolicy())
	p, err := installplan.New(installplan.Plan{
		Ecosystem: "npm", Operation: installplan.OperationNPMCI,
		TargetDir: targetDir, InstallInput: "package-lock.json", InstallInputDigest: installplan.InputDigest(lockBytes),
		RootIdentity: root, PolicyVersion: eng.PolicyVersion(), PolicyDigest: eng.PolicyDigest(),
		Graph: depgraph.Graph{
			Ecosystem: "npm", Roots: []string{"npm/app@1.0.0"},
			Nodes:        []depgraph.Node{{Ecosystem: "npm", Name: "app", Version: "1.0.0", Source: depgraph.SourceRegistry, Digests: map[string]string{"sha256": dig.Hex}}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
		},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem: "npm", Name: "app", Version: "1.0.0", Filename: "app-1.0.0.tgz",
			Digests: []artifact.Digest{dig}, VerifiedDigest: addr.String(), Status: installplan.VerificationVerified,
		}},
		Verification: installplan.Verification{MetadataVerified: true, ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(base, "audit", "audit.jsonl")
	stateDir := filepath.Join(base, "state")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	readRoots := []string{targetDir, storeDir}
	for _, sys := range []string{"/bin", "/usr", "/lib", "/lib64"} {
		if info, serr := os.Stat(sys); serr == nil && info.IsDir() {
			readRoots = append(readRoots, sys)
		}
	}

	execRoots := []string{"/bin", "/usr/bin"}
	if echoDir := filepath.Dir(echoResolved); echoDir != "/bin" && echoDir != "/usr/bin" {
		execRoots = append(execRoots, echoDir)
	}

	prof := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "confined-installer-harness",
		Mode:               sandbox.ModeConfined,
		WorkDir:            targetDir,
		ReadRoots:          readRoots,
		WriteRoots:         []string{nodeMods},
		ReadFiles:          []string{"/dev/null", "/dev/urandom", "/dev/zero"},
		WriteFiles:         []string{"/dev/null"},
		ExecRoots:          execRoots,
		AllowedExecutables: []string{echoResolved},
		EnvAllowlist:       []string{"PATH", "LANG"},
		EnvFixed:           map[string]string{"PATH": "/bin:/usr/bin", "HOME": targetDir},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		Limits:             sandbox.Limits{MaxProcesses: 64, MaxOpenFiles: 256},
		RequiredControls:   sandbox.MandatoryControls(),
	}

	m := &installer.Mediator{
		Plan:      p,
		Engine:    eng,
		Journal:   j,
		Store:     st,
		SessionID: "test-confined-install",
		Mode:      sandbox.ModeConfined,
		Commands:  map[string]string{"npm": echoPath},
		Sandbox: &installer.SandboxOptions{
			Profile:   &prof,
			AuditPath: auditPath,
			StateDir:  stateDir,
		},
		PostVerify: func(_ context.Context, out installer.Outcome) error {
			if !strings.Contains(out.StdoutTail, "--ignore-scripts") {
				return os.ErrInvalid
			}
			return nil
		},
		Now: func() time.Time { return now },
	}

	out, applyErr := m.Apply(context.Background(), installer.Request{PlanDigest: p.PlanDigest, Confirm: true})
	if applyErr != nil {
		t.Fatalf("confined Apply error: %v (out=%+v)", applyErr, out)
	}
	if !out.Authorized || !out.Dispatched || !out.Installed || !out.Verified || !out.Confined || out.SandboxSessionID == "" {
		t.Fatalf("expected complete confined mediator outcome, got %+v", out)
	}
	if !strings.Contains(out.StdoutTail, "ci --no-audit --no-fund --prefer-offline --ignore-scripts") {
		t.Fatalf("unexpected confined command args echoed: %q", out.StdoutTail)
	}

	_ = j.Close()
	vr, verr := audit.VerifyFile(auditPath)
	if verr != nil || !vr.Valid || vr.RecordCount < 5 {
		t.Fatalf("audit verification failed after confined mediator run: vr=%+v err=%v", vr, verr)
	}
}
