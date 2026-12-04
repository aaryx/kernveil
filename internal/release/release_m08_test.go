package release

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRelease_Mission08_ValidationAndHelpers(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	badCases := []struct {
		name string
		cfg  BuildConfig
	}{
		{"invalid semver", BuildConfig{Version: "not-a-tag", RepoRoot: tmp, OutDir: filepath.Join(tmp, "out")}},
		{"empty repo root", BuildConfig{Version: "v0.8.0-rc.1", RepoRoot: "", OutDir: filepath.Join(tmp, "out")}},
		{"empty out dir", BuildConfig{Version: "v0.8.0-rc.1", RepoRoot: tmp, OutDir: ""}},
		{"missing required docs", BuildConfig{Version: "v0.8.0-rc.1", RepoRoot: tmp, OutDir: filepath.Join(tmp, "out")}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := BuildAll(ctx, tc.cfg); err == nil {
				t.Fatalf("expected BuildAll error for %s", tc.name)
			}
		})
	}

	// Missing Go binary fails cleanly during target compilation after reading doc files.
	repoLike := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoLike, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"README.md", "LICENSE", "SECURITY.md", "THIRD_PARTY_NOTICES.md"} {
		if err := os.WriteFile(filepath.Join(repoLike, f), []byte("stub"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := BuildAll(ctx, BuildConfig{
		Version:         "v0.8.0-rc.1",
		RepoRoot:        repoLike,
		OutDir:          filepath.Join(tmp, "dist"),
		GoBinary:        filepath.Join(tmp, "does-not-exist-go"),
		SourceDateEpoch: 1700000000,
	}); err == nil {
		t.Fatal("expected BuildAll error when GoBinary is missing")
	}

	// Verify filteredGoBuildEnv strips host toolchain overrides and pins reproducibility vars.
	env := filteredGoBuildEnv(
		[]string{"PATH=/usr/bin", "GOOS=darwin", "GOARCH=arm64", "CGO_ENABLED=1", "SOURCE_DATE_EPOCH=1", "GOWORK=custom"},
		"linux", "amd64", "1700000123",
	)
	joined := strings.Join(env, "\n")
	for _, want := range []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "SOURCE_DATE_EPOCH=1700000123"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("filteredGoBuildEnv missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "GOWORK=custom") || strings.Contains(joined, "GOARCH=arm64") {
		t.Fatalf("filteredGoBuildEnv leaked filtered variable:\n%s", joined)
	}

	// Archive validation edge cases.
	if err := WriteDeterministicTarGz(filepath.Join(tmp, "empty.tar.gz"), nil, time.Unix(0, 0)); err == nil {
		t.Fatal("expected empty archive error")
	}
	if err := WriteDeterministicZip(filepath.Join(tmp, "dup.zip"), []ArchiveEntry{
		{Name: "a/b.txt", Data: []byte("1")},
		{Name: "a/b.txt", Data: []byte("2")},
	}, time.Unix(0, 0)); err == nil {
		t.Fatal("expected duplicate archive entry error")
	}
	if isLowerHex64("abc") || isLowerHex64(strings.Repeat("G", 64)) || !isLowerHex64(strings.Repeat("a", 64)) {
		t.Fatal("unexpected isLowerHex64 result")
	}
}
