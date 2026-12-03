package installer_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installer"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/sandbox"
	"github.com/kernveil/kernveil/internal/supplypolicy"
)

func TestRealPipInstall_VerifiedOfflineWheel(t *testing.T) {
	pipBin := findPipExecutable(t)
	if pipBin == "" {
		t.Skip("real pip binary not present in this environment")
	}

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rootDir := t.TempDir()
	workRoot := filepath.Join(rootDir, "work")
	kvDir := filepath.Join(rootDir, "kv")
	projectDir := filepath.Join(workRoot, "proj")
	targetSite := filepath.Join(projectDir, "site-packages")
	stageDir := filepath.Join(workRoot, "stage")
	storeDir := filepath.Join(kvDir, "store")
	auditPath := filepath.Join(kvDir, "audit", "audit.jsonl")
	stateDir := filepath.Join(kvDir, "state")
	for _, d := range []string{projectDir, targetSite, stageDir, kvDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	whlName := "kvbenign-1.0.0-py3-none-any.whl"
	whlBytes := buildSyntheticWheel(t, "kvbenign", "1.0.0")
	whlSHA256 := sha256.Sum256(whlBytes)
	whlHex := hex.EncodeToString(whlSHA256[:])

	st, err := artifact.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	dig := artifact.Digest{Algorithm: artifact.AlgorithmSHA256, Hex: whlHex}
	if _, _, err := st.Put(bytes.NewReader(whlBytes), artifact.Expected{Digests: []artifact.Digest{dig}}); err != nil {
		t.Fatalf("store wheel: %v", err)
	}

	reqContent := []byte("kvbenign==1.0.0 --hash=sha256:" + whlHex + "\n")
	if err := os.WriteFile(filepath.Join(projectDir, "requirements.txt"), reqContent, 0o600); err != nil {
		t.Fatal(err)
	}

	pol := supplypolicy.DefaultPolicy()
	pol.MinPackageAgeDays = 0
	pol.RequireCompleteClosure = false
	eng, err := supplypolicy.New(pol)
	if err != nil {
		t.Fatal(err)
	}

	plan, err := installplan.New(installplan.Plan{
		Ecosystem:          pkgid.EcosystemPyPI,
		Operation:          installplan.OperationPipInstallHashes,
		TargetDir:          projectDir,
		InstallInput:       "requirements.txt",
		InstallInputDigest: installplan.InputDigest(reqContent),
		RootIdentity: pkgid.Identity{
			Ecosystem: pkgid.EcosystemPyPI, CanonicalName: "kvbenign", ExactVersion: "1.0.0",
			ConstraintKind: pkgid.ConstraintExact, SourceKind: pkgid.SourceRegistry, RegistryID: pkgid.RegistryPyPI,
		},
		PolicyVersion: eng.PolicyVersion(),
		PolicyDigest:  eng.PolicyDigest(),
		Graph: depgraph.Graph{
			Ecosystem:    pkgid.EcosystemPyPI,
			Roots:        []string{"pypi/kvbenign==1.0.0"},
			Nodes:        []depgraph.Node{{Ecosystem: pkgid.EcosystemPyPI, Name: "kvbenign", Version: "1.0.0", Source: depgraph.SourceRegistry}},
			Completeness: depgraph.Completeness{PinnedSet: true, Reason: "REQUIREMENTS_FILE_HAS_NO_EDGE_INFORMATION"},
		},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem:      pkgid.EcosystemPyPI,
			Name:           "kvbenign",
			Version:        "1.0.0",
			Filename:       whlName,
			Kind:           "wheel",
			Digests:        []artifact.Digest{dig},
			VerifiedDigest: dig.String(),
			Status:         installplan.VerificationVerified,
		}},
		Verification: installplan.Verification{MetadataVerified: true, ArtifactDigestVerified: true, PinnedSetComplete: true},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	wheelhouse, err := installer.StagePipWheelhouse(st, plan, stageDir)
	if err != nil {
		t.Fatalf("StagePipWheelhouse: %v", err)
	}

	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	m := &installer.Mediator{
		Plan:            plan,
		Engine:          eng,
		Journal:         j,
		Store:           st,
		SessionID:       "sess-real-pip",
		Mode:            config.ModeGateway,
		Commands:        map[string]string{pkgid.EcosystemPyPI: pipBin},
		OfflineWheelDir: wheelhouse,
		PipTargetDir:    targetSite,
		AllowedEnv:      append([]string(nil), config.DefaultConfig().Execution.AllowedEnv...),
		HostEnviron:     os.Environ(),
		Timeout:         60 * time.Second,
		PostVerify: func(_ context.Context, _ installer.Outcome) error {
			if _, serr := os.Stat(filepath.Join(targetSite, "kvbenign", "__init__.py")); serr != nil {
				return serr
			}
			return nil
		},
		Now: func() time.Time { return now },
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && sandbox.DetectCapabilities().Supported() {
		tmpSub := filepath.Join(targetSite, ".tmp")
		configureRealInstallerSandbox(t, m, j, rootDir, projectDir, stageDir, auditPath, stateDir, storeDir, pkgid.EcosystemPyPI, pipBin, []string{targetSite}, targetSite, tmpSub)
	}

	out, applyErr := m.Apply(context.Background(), installer.Request{PlanDigest: plan.PlanDigest, Confirm: true})
	if applyErr != nil || !out.Installed || !out.Verified {
		t.Fatalf("real offline pip install failed: err=%v out=%+v", applyErr, out)
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && sandbox.DetectCapabilities().Supported() && !out.Confined {
		t.Fatalf("expected confined=true on Linux, got %+v", out)
	}
	installedInit := filepath.Join(targetSite, "kvbenign", "__init__.py")
	if _, err := os.Stat(installedInit); err != nil {
		t.Fatalf("expected installed module at %s: %v", installedInit, err)
	}
	_ = j.Close()
	if vr, verr := audit.VerifyFile(auditPath); verr != nil || !vr.Valid {
		t.Fatalf("audit chain verification failed: vr=%+v err=%v", vr, verr)
	}
}

func TestRealNPMInstall_OfflineAndIgnoreScripts(t *testing.T) {
	npmBin := findNPMExecutable(t)
	if npmBin == "" {
		t.Skip("real npm binary not present in this environment")
	}

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rootDir := t.TempDir()
	workRoot := filepath.Join(rootDir, "work")
	kvDir := filepath.Join(rootDir, "kv")
	projectDir := filepath.Join(workRoot, "proj")
	stageDir := filepath.Join(workRoot, "stage")
	storeDir := filepath.Join(kvDir, "store")
	auditPath := filepath.Join(kvDir, "audit", "audit.jsonl")
	stateDir := filepath.Join(kvDir, "state")
	for _, d := range []string{projectDir, stageDir, kvDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	pkgURL := "https://registry.npmjs.org/kvbenign/-/kvbenign-1.0.0.tgz"
	tgzBytes := buildSyntheticNPMTarball(t, "kvbenign", "1.0.0")
	sum512 := sha512.Sum512(tgzBytes)
	sri512 := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])
	dig512 := artifact.Digest{Algorithm: artifact.AlgorithmSHA512, Hex: hex.EncodeToString(sum512[:])}

	st, err := artifact.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Put(bytes.NewReader(tgzBytes), artifact.Expected{Digests: []artifact.Digest{dig512}}); err != nil {
		t.Fatalf("store npm tarball: %v", err)
	}

	pkgJSON := []byte(`{"name":"consumer","version":"1.0.0","dependencies":{"kvbenign":"1.0.0"}}` + "\n")
	lockObj := map[string]any{
		"name":            "consumer",
		"version":         "1.0.0",
		"lockfileVersion": 3,
		"requires":        true,
		"packages": map[string]any{
			"": map[string]any{
				"name":         "consumer",
				"version":      "1.0.0",
				"dependencies": map[string]string{"kvbenign": "1.0.0"},
			},
			"node_modules/kvbenign": map[string]any{
				"version":   "1.0.0",
				"resolved":  pkgURL,
				"integrity": sri512,
			},
		},
	}
	lockBytes, _ := json.MarshalIndent(lockObj, "", "  ")
	if err := os.WriteFile(filepath.Join(projectDir, "package.json"), pkgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "package-lock.json"), lockBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	pol := supplypolicy.DefaultPolicy()
	pol.MinPackageAgeDays = 0
	eng, err := supplypolicy.New(pol)
	if err != nil {
		t.Fatal(err)
	}

	plan, err := installplan.New(installplan.Plan{
		Ecosystem:          pkgid.EcosystemNPM,
		Operation:          installplan.OperationNPMCI,
		TargetDir:          projectDir,
		InstallInput:       "package-lock.json",
		InstallInputDigest: installplan.InputDigest(lockBytes),
		RootIdentity: pkgid.Identity{
			Ecosystem: pkgid.EcosystemNPM, CanonicalName: "kvbenign", ExactVersion: "1.0.0",
			ConstraintKind: pkgid.ConstraintExact, SourceKind: pkgid.SourceRegistry, RegistryID: pkgid.RegistryNPM,
		},
		PolicyVersion: eng.PolicyVersion(),
		PolicyDigest:  eng.PolicyDigest(),
		Graph: depgraph.Graph{
			Ecosystem:    pkgid.EcosystemNPM,
			Roots:        []string{"npm/kvbenign@1.0.0"},
			Nodes:        []depgraph.Node{{Ecosystem: pkgid.EcosystemNPM, Name: "kvbenign", Version: "1.0.0", Source: depgraph.SourceRegistry}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
		},
		Artifacts: []installplan.ArtifactRecord{{
			Ecosystem:      pkgid.EcosystemNPM,
			Name:           "kvbenign",
			Version:        "1.0.0",
			Filename:       "kvbenign-1.0.0.tgz",
			Kind:           "tarball",
			URL:            pkgURL,
			Digests:        []artifact.Digest{dig512},
			VerifiedDigest: dig512.String(),
			Status:         installplan.VerificationVerified,
		}},
		Verification: installplan.Verification{MetadataVerified: true, ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	npmCache, err := installer.StageNPMOfflineCache(st, plan, stageDir)
	if err != nil {
		t.Fatalf("StageNPMOfflineCache: %v", err)
	}

	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	m := &installer.Mediator{
		Plan:               plan,
		Engine:             eng,
		Journal:            j,
		Store:              st,
		SessionID:          "sess-real-npm",
		Mode:               config.ModeGateway,
		Commands:           map[string]string{pkgid.EcosystemNPM: npmBin},
		OfflineNPMCacheDir: npmCache,
		AllowedEnv:         append([]string(nil), config.DefaultConfig().Execution.AllowedEnv...),
		HostEnviron:        os.Environ(),
		Timeout:            60 * time.Second,
		PostVerify: func(_ context.Context, _ installer.Outcome) error {
			if _, serr := os.Stat(filepath.Join(projectDir, "node_modules", "kvbenign", "index.js")); serr != nil {
				return serr
			}
			if _, serr := os.Stat(filepath.Join(projectDir, "PWNED_BY_SCRIPT")); serr == nil {
				return os.ErrInvalid
			}
			return nil
		},
		Now: func() time.Time { return now },
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && sandbox.DetectCapabilities().Supported() {
		nmDir := filepath.Join(projectDir, "node_modules")
		_ = os.MkdirAll(nmDir, 0o777)
		tmpSub := filepath.Join(npmCache, "tmp")
		configureRealInstallerSandbox(t, m, j, rootDir, projectDir, stageDir, auditPath, stateDir, storeDir, pkgid.EcosystemNPM, npmBin, []string{nmDir, npmCache}, npmCache, tmpSub)
	}

	out, applyErr := m.Apply(context.Background(), installer.Request{PlanDigest: plan.PlanDigest, Confirm: true})
	if applyErr != nil || !out.Installed || !out.Verified {
		t.Fatalf("real offline npm install failed: err=%v out=%+v", applyErr, out)
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && sandbox.DetectCapabilities().Supported() && !out.Confined {
		t.Fatalf("expected confined=true on Linux, got %+v", out)
	}

	// Prove package installed purely offline AND lifecycle script canary NEVER ran.
	if _, err := os.Stat(filepath.Join(projectDir, "node_modules", "kvbenign", "index.js")); err != nil {
		t.Fatalf("expected offline package file installed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(projectDir, "PWNED_BY_SCRIPT")); err == nil {
		t.Fatal("npm preinstall sentinel executed despite --ignore-scripts!")
	}
	_ = j.Close()
	if vr, verr := audit.VerifyFile(auditPath); verr != nil || !vr.Valid {
		t.Fatalf("audit chain verification failed: vr=%+v err=%v", vr, verr)
	}
}

func findPipExecutable(t *testing.T) string {
	t.Helper()
	for _, cand := range []string{"pip3", "pip"} {
		if p, err := exec.LookPath(cand); err == nil {
			if runtime.GOOS == "linux" && strings.HasPrefix(p, "/mnt/") {
				continue
			}
			return p
		}
	}
	if runtime.GOOS == "windows" {
		p := `C:\Python314\Scripts\pip.exe`
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func findNPMExecutable(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("npm"); err == nil {
		if runtime.GOOS == "linux" && strings.HasPrefix(p, "/mnt/") {
			return ""
		}
		// On Windows LookPath returns npm.ps1 or npm.cmd; exec.Command requires .cmd on Windows (no PowerShell wrapper).
		if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(p), ".ps1") {
			cmd := strings.TrimSuffix(p, filepath.Ext(p)) + ".cmd"
			if _, err := os.Stat(cmd); err == nil {
				return cmd
			}
		}
		return p
	}
	return ""
}

func buildSyntheticWheel(t *testing.T, pkg, ver string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	distInfo := pkg + "-" + ver + ".dist-info"
	files := map[string]string{
		pkg + "/__init__.py":   "VALUE = 'kernveil-offline-verified'\n",
		distInfo + "/WHEEL":    "Wheel-Version: 1.0\nGenerator: kernveil-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
		distInfo + "/METADATA": "Metadata-Version: 2.1\nName: " + pkg + "\nVersion: " + ver + "\n",
		distInfo + "/RECORD":   distInfo + "/RECORD,,\n",
	}
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildSyntheticNPMTarball(t *testing.T, pkg, ver string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	pkgJSON := `{"name":"` + pkg + `","version":"` + ver + `","main":"index.js","scripts":{"preinstall":"node -e \"require('fs').writeFileSync('../../PWNED_BY_SCRIPT','1')\"","postinstall":"node -e \"require('fs').writeFileSync('../../PWNED_BY_SCRIPT','1')\""}}` + "\n"
	indexJS := "module.exports = { ok: true };\n"

	entries := []struct {
		name string
		data []byte
	}{
		{"package/package.json", []byte(pkgJSON)},
		{"package/index.js", []byte(indexJS)},
	}
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     int64(len(e.data)),
			ModTime:  time.Unix(1700000000, 0).UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func configureRealInstallerSandbox(
	t *testing.T,
	m *installer.Mediator,
	j *audit.Journal,
	rootDir, projectDir, stageDir, auditPath, stateDir, storeDir, ecosystem, toolBin string,
	writableDirs []string,
	homeDir, tmpSub string,
) {
	t.Helper()
	workRoot := filepath.Dir(projectDir)
	for _, p := range []string{filepath.Dir(rootDir), rootDir, workRoot, projectDir, stageDir, homeDir} {
		_ = os.Chmod(p, 0o777)
	}
	for _, w := range writableDirs {
		_ = os.MkdirAll(w, 0o777)
		_ = os.Chmod(w, 0o777)
	}
	for _, rootWalk := range append([]string{workRoot, projectDir, stageDir}, writableDirs...) {
		_ = filepath.Walk(rootWalk, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if p == tmpSub {
				return nil
			}
			if info.IsDir() {
				_ = os.Chmod(p, 0o777)
			} else {
				_ = os.Chmod(p, 0o666)
			}
			return nil
		})
	}

	resolvedTool, rerr := filepath.EvalSymlinks(toolBin)
	if rerr != nil {
		resolvedTool = toolBin
	}
	writable := append(append([]string(nil), writableDirs...), tmpSub)
	prof, perr := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Name:       "real-" + ecosystem + "-confined",
		Workspace:  workRoot,
		Writable:   writable,
		Executable: []string{"/bin/sh"},
		Timeout:    60,
	})
	if perr != nil {
		t.Fatalf("build strict offline profile for %s: %v", ecosystem, perr)
	}
	prof.WorkDir = projectDir
	appendUnique := func(dst []string, items ...string) []string {
		seen := make(map[string]struct{}, len(dst))
		for _, existing := range dst {
			seen[filepath.Clean(existing)] = struct{}{}
		}
		for _, item := range items {
			if item == "" {
				continue
			}
			c := filepath.Clean(item)
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				dst = append(dst, c)
			}
		}
		return dst
	}
	prof.AllowedExecutables = appendUnique(nil, toolBin, resolvedTool)
	for _, d := range []string{filepath.Dir(toolBin), filepath.Dir(resolvedTool), "/usr/bin", "/usr/local/bin"} {
		if st, serr := os.Stat(d); serr == nil && st.IsDir() {
			prof.ExecRoots = appendUnique(prof.ExecRoots, d)
		}
	}
	for _, d := range []string{"/etc", "/usr/local"} {
		if st, serr := os.Stat(d); serr == nil && st.IsDir() {
			prof.ReadRoots = appendUnique(prof.ReadRoots, d)
		}
	}
	prof.TmpDir = tmpSub
	prof.EnvFixed["HOME"] = homeDir
	prof.EnvFixed["TMPDIR"] = tmpSub
	hc := sandbox.ResolveHostContext(auditPath, stateDir, nil, nil, []string{storeDir}, nil)
	m.Mode = sandbox.ModeConfined
	m.Sandbox = &installer.SandboxOptions{
		Profile:      &prof,
		AuditPath:    auditPath,
		AuditJournal: j,
		StateDir:     stateDir,
		HostContext:  &hc,
	}
	m.Commands[ecosystem] = resolvedTool
}
