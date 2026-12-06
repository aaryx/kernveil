package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKernveilReleaseMain_FlagAndBuildFailurePaths(t *testing.T) {
	if code := run([]string{"--unknown-flag"}); code != 2 {
		t.Fatalf("expected exit 2 on unknown flag, got %d", code)
	}
	if code := run([]string{"--repo", t.TempDir(), "--out", filepath.Join(t.TempDir(), "out"), "--version", "not-semver"}); code != 1 {
		t.Fatalf("expected exit 1 on invalid semver / missing repo docs, got %d", code)
	}
	if code := run([]string{"--repo", t.TempDir(), "--out", filepath.Join(t.TempDir(), "out"), "--version", "v0.8.0-rc.1", "--epoch", "1700000000"}); code != 1 {
		t.Fatalf("expected exit 1 when required README/LICENSE files missing from empty repo, got %d", code)
	}
}

func TestKernveilReleaseMain_EndToEndWithStubCompiler(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	// Deterministic fast stub Go compiler writing a tiny payload to arg -o <binPath>.
	mockGo := filepath.Join(tmp, "mock-go.sh")
	body := "#!/bin/sh\nprintf 'stub-binary-%s\\n' \"$5\" > \"$5\"\n"
	if runtime.GOOS == "windows" {
		mockGo = filepath.Join(tmp, "mock-go.cmd")
		body = "@echo off\r\necho stub-binary-%5> \"%~5\"\r\n"
	}
	if err := os.WriteFile(mockGo, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "dist")
	manPath := filepath.Join(tmp, "manifest.json")
	code := run([]string{
		"--repo", repoRoot,
		"--out", outDir,
		"--go", mockGo,
		"--version", "v0.8.0-rc.1",
		"--manifest", manPath,
	})
	if code != 0 {
		t.Fatalf("expected exit 0 from kernveil-release run, got %d", code)
	}
	manData, err := os.ReadFile(manPath)
	if err != nil || !strings.Contains(string(manData), "SHA256SUMS") {
		t.Fatalf("expected release manifest with SHA256SUMS, err=%v data=%s", err, string(manData))
	}
	// Unwritable manifest path (directory) returns exit 1 cleanly.
	if code := run([]string{"--repo", repoRoot, "--out", outDir, "--go", mockGo, "--version", "v0.8.0-rc.1", "--epoch", "1700000000", "--manifest", tmp}); code != 1 {
		t.Fatalf("expected exit 1 on unwritable manifest dir, got %d", code)
	}
}
