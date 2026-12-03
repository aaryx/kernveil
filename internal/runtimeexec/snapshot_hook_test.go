package runtimeexec

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/snapshot"
)

func TestRuntimeExecRequiredSnapshotBlocksOnFailureAndCapturesDiff(t *testing.T) {
	base := t.TempDir()
	snapStore, err := snapshot.Open(filepath.Join(base, "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(base, "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	// Missing SnapshotStore / SnapshotRoot with RequirePreSnapshot=true must block launch.
	_, err = Run(context.Background(), Spec{
		Mode:               ModeUnconfined,
		Command:            "go",
		Args:               []string{"version"},
		AuditJournal:       j,
		RequirePreSnapshot: true,
	}, 4096)
	if err == nil || !strings.Contains(err.Error(), "SNAPSHOT_REQUIRED_FAILED") {
		t.Fatalf("expected SNAPSHOT_REQUIRED_FAILED error, got %v", err)
	}

	// Valid pre + post snapshot execution over workspace.
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "seed.txt"), []byte("initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var cmd string
	var args []string
	if runtime.GOOS == "windows" {
		cmd = "cmd"
		args = []string{"/C", "echo", "ok", ">", filepath.Join(ws, "created.txt")}
	} else {
		cmd = "sh"
		args = []string{"-c", "echo ok > " + filepath.Join(ws, "created.txt")}
	}
	res, err := Run(context.Background(), Spec{
		Mode:                ModeUnconfined,
		Command:             cmd,
		Args:                args,
		AuditJournal:        j,
		SnapshotStore:       snapStore,
		SnapshotRoot:        ws,
		RequirePreSnapshot:  true,
		CapturePostSnapshot: true,
		SessionID:           "kvs-1122334455667788",
	}, 4096)
	if err != nil {
		t.Fatalf("Run with snapshots: %v (stderr=%s)", err, res.Stderr)
	}
	if res.PreSnapshot == nil || res.PostSnapshot == nil || res.PrePostDiff == nil {
		t.Fatalf("expected PreSnapshot, PostSnapshot, and PrePostDiff, got %+v", res)
	}
	if res.PrePostDiff.ChangedCount < 1 {
		t.Fatalf("expected PrePostDiff ChangedCount >= 1, got %+v", res.PrePostDiff)
	}
}
