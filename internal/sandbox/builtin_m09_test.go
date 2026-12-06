package sandbox_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/sandbox"
)

func TestMission09_D09_05_NewStrictOfflineResolvesWritableAgainstEvaluatedWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		// On Windows, NewStrictOffline rejects Windows drive paths via Profile.Validate()
		// because CONFINED profiles require POSIX "/" paths; verify fail-closed error cleanly.
		ws := t.TempDir()
		_, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
			Workspace: ws,
			Writable:  []string{"out"},
		})
		if err == nil || !strings.Contains(err.Error(), "must be absolute") {
			t.Fatalf("expected POSIX absolute-path refusal on Windows, got %v", err)
		}
		return
	}

	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	out := filepath.Join(ws, "out")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	aliasWS := filepath.Join(base, "ws-link")
	if err := os.Symlink(ws, aliasWS); err != nil {
		t.Fatalf("symlink workspace: %v", err)
	}
	aliasOut := filepath.Join(aliasWS, "out")
	if prof, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Workspace:  aliasWS,
		Writable:   []string{aliasOut},
		Executable: []string{"/bin/sh"},
	}); err != nil {
		t.Fatalf("expected symlinked workspace+writable to resolve to evaluated root: %v", err)
	} else if len(prof.WriteRoots) != 1 || prof.WriteRoots[0] != out {
		t.Fatalf("expected canonical WriteRoot %q, got %v", out, prof.WriteRoots)
	}

	// A symlink inside the workspace pointing outside MUST be caught fail-closed!
	escapeLink := filepath.Join(ws, "escape-link")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatalf("symlink escape: %v", err)
	}
	if _, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Workspace:  ws,
		Writable:   []string{escapeLink},
		Executable: []string{"/bin/sh"},
	}); err == nil || !strings.Contains(err.Error(), "inside the workspace") {
		t.Fatalf("expected symlink escape writable root to fail closed, got %v", err)
	}

	// Relative non-existent subdirectory under workspace also resolves cleanly.
	profMissing, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Workspace:  ws,
		Writable:   []string{"build/artifacts"},
		Executable: []string{"/bin/sh"},
	})
	if err != nil {
		t.Fatalf("expected missing relative subdir to resolve: %v", err)
	}
	if len(profMissing.WriteRoots) != 1 || profMissing.WriteRoots[0] != filepath.Join(ws, "build/artifacts") {
		t.Fatalf("unexpected resolved missing WriteRoots: %v", profMissing.WriteRoots)
	}

	// A symlinked TmpSubdir inside an otherwise allowed writable root pointing outside MUST fail closed.
	tmpEscape := filepath.Join(out, "tmp-link")
	if err := os.Symlink(outside, tmpEscape); err != nil {
		t.Fatalf("symlink tmpdir escape: %v", err)
	}
	if _, err := sandbox.NewStrictOffline(sandbox.StrictOfflineOptions{
		Workspace:  ws,
		Writable:   []string{out},
		TmpSubdir:  "tmp-link",
		Executable: []string{"/bin/sh"},
	}); err == nil {
		t.Fatalf("expected symlinked TmpSubdir escaping writable root to fail closed")
	}
}
