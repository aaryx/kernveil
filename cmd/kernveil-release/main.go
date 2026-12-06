// Command kernveil-release builds deterministic cross-platform release archives,
// verifies archive member safety, and writes/verifies SHA256SUMS.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aaryx/kernveil/internal/release"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("kernveil-release", flag.ContinueOnError)
	repoRoot := fs.String("repo", ".", "repository root")
	outDir := fs.String("out", ".artifacts/release", "release output directory")
	goBin := fs.String("go", "go", "go compiler binary path")
	version := fs.String("version", "v0.8.0-rc.1", "semantic version tag")
	commit := fs.String("commit", "", "git commit hash (auto-detected if empty)")
	channel := fs.String("channel", "", "release channel override (rc|release)")
	buildStatus := fs.String("status", "", "build status override (pre-release|release)")
	epoch := fs.Int64("epoch", -1, "SOURCE_DATE_EPOCH unix timestamp (-1 uses latest git commit time)")
	jsonOut := fs.String("manifest", "", "optional JSON build manifest output path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	absRepo, err := filepath.Abs(*repoRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve repo root: %v\n", err)
		return 1
	}
	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve out dir: %v\n", err)
		return 1
	}

	resolvedCommit := strings.TrimSpace(*commit)
	if resolvedCommit == "" {
		out, err := exec.Command("git", "-C", absRepo, "rev-parse", "HEAD").Output() // #nosec G204 -- controlled git metadata query
		if err == nil {
			resolvedCommit = strings.TrimSpace(string(out))
		} else {
			resolvedCommit = "unknown"
		}
	}

	resolvedEpoch := *epoch
	if resolvedEpoch < 0 {
		out, err := exec.Command("git", "-C", absRepo, "log", "-1", "--format=%ct").Output() // #nosec G204 -- controlled git commit timestamp query
		if err == nil {
			if parsed, perr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); perr == nil && parsed >= 0 {
				resolvedEpoch = parsed
			}
		}
		if resolvedEpoch < 0 {
			resolvedEpoch = 0
		}
	}

	artifacts, sumsPath, err := release.BuildAll(context.Background(), release.BuildConfig{
		RepoRoot:        absRepo,
		OutDir:          absOut,
		GoBinary:        *goBin,
		Version:         *version,
		Commit:          resolvedCommit,
		Channel:         *channel,
		BuildStatus:     *buildStatus,
		SourceDateEpoch: resolvedEpoch,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "release build failed: %v\n", err)
		return 1
	}

	summary := map[string]any{
		"version":           *version,
		"commit":            resolvedCommit,
		"source_date_epoch": resolvedEpoch,
		"checksums":         sumsPath,
		"artifacts":         artifacts,
	}
	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode manifest: %v\n", err)
		return 1
	}
	encoded = append(encoded, '\n')
	if *jsonOut != "" {
		if err := os.WriteFile(*jsonOut, encoded, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write manifest %s: %v\n", *jsonOut, err)
			return 1
		}
	}
	_, _ = os.Stdout.Write(encoded)
	return 0
}
