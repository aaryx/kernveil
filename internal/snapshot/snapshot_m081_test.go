package snapshot_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/snapshot"
)

func TestSnapshot_M081_QuotasTamperAndDiffEdgeCases(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ws, "one.txt"), []byte("123456"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "a", "b", "two.txt"), []byte("123456"), 0o600)

	store, err := snapshot.Open(filepath.Join(tmp, "snaps"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// 1. Quota bounds fail closed instead of silently truncating.
	if _, err := store.Create(snapshot.CreateInput{TargetRoot: ws, Limits: snapshot.Limits{MaxFiles: 1}, Now: now}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxFiles, got %v", err)
	}
	if _, err := store.Create(snapshot.CreateInput{TargetRoot: ws, Limits: snapshot.Limits{MaxFileBytes: 4}, Now: now}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxFileBytes, got %v", err)
	}
	if _, err := store.Create(snapshot.CreateInput{TargetRoot: ws, Limits: snapshot.Limits{MaxTotalBytes: 8}, Now: now}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxTotalBytes, got %v", err)
	}
	if _, err := store.Create(snapshot.CreateInput{TargetRoot: ws, Limits: snapshot.Limits{MaxDepth: 1}, Now: now}); !errors.Is(err, snapshot.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxDepth, got %v", err)
	}

	// 2. Capture clean baseline, then verify tamper detection on blob and manifest.
	m1, err := store.Create(snapshot.CreateInput{TargetRoot: ws, Label: "baseline", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if list, err := store.List(); err != nil || len(list) != 1 {
		t.Fatalf("List failed: %v len=%d", err, len(list))
	}
	if _, err := store.VerifySnapshot("kvsnap-missing"); !errors.Is(err, snapshot.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing snapshot, got %v", err)
	}

	// Corrupt stored content-addressed blob -> ReadBlobVerified & VerifySnapshot fail closed.
	var targetHash string
	for _, e := range m1.Entries {
		if e.Type == snapshot.EntryRegular {
			targetHash = e.SHA256
			break
		}
	}
	blobPath := filepath.Join(store.Dir(), "blobs", targetHash[:2], targetHash)
	_ = os.WriteFile(blobPath, []byte("corrupted-blob-bytes"), 0o600)
	if _, err := store.ReadBlobVerified(targetHash); !errors.Is(err, snapshot.ErrBlobCorrupt) {
		t.Fatalf("expected ErrBlobCorrupt for tampered blob, got %v", err)
	}
	if _, err := store.VerifySnapshot(m1.SnapshotID); !errors.Is(err, snapshot.ErrBlobCorrupt) {
		t.Fatalf("expected VerifySnapshot ErrBlobCorrupt for tampered blob, got %v", err)
	}
	// Restore blob so second snapshot can verify.
	origSum := sha256.Sum256([]byte("123456"))
	if hex.EncodeToString(origSum[:]) != targetHash {
		t.Fatalf("unexpected hash")
	}
	_ = os.WriteFile(blobPath, []byte("123456"), 0o600)

	// Create second snapshot after deleting a file & modifying mode/content, then test Diff + unsupported diff entries.
	_ = os.WriteFile(filepath.Join(ws, "one.txt"), []byte("changed!"), 0o600)
	_ = os.Remove(filepath.Join(ws, "a", "b", "two.txt"))
	m2, err := store.Create(snapshot.CreateInput{TargetRoot: ws, Now: now.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	diff, err := store.Diff(m1.SnapshotID, m2.SnapshotID, true)
	if err != nil || diff.ChangedCount < 2 {
		t.Fatalf("unexpected diff: %+v (%v)", diff, err)
	}
	// Tamper manifest_digest -> Get/VerifySnapshot refuse.
	manPath := filepath.Join(store.Dir(), "manifests", m2.SnapshotID+".json")
	rawMan, _ := os.ReadFile(manPath)
	tampered := strings.Replace(string(rawMan), m2.ManifestDigest, strings.Repeat("0", 64), 1)
	_ = os.WriteFile(manPath, []byte(tampered), 0o600)
	if _, err := store.Get(m2.SnapshotID); err == nil {
		t.Fatal("expected Get to reject tampered manifest_digest")
	}

	// Unsupported and mode-change DiffEntries paths.
	rep := snapshot.DiffEntries("b", "a", ws,
		[]snapshot.Entry{
			{RelPath: "link", Type: snapshot.EntryUnsupported, Mode: 1},
			{RelPath: "f", Type: snapshot.EntryRegular, Mode: 0o600, SHA256: targetHash, Recoverable: true},
		},
		[]snapshot.Entry{
			{RelPath: "link", Type: snapshot.EntryUnsupported, Mode: 2, Note: "changed mode"},
			{RelPath: "newlink", Type: snapshot.EntryUnsupported, Note: "new symlink"},
			{RelPath: "f", Type: snapshot.EntryRegular, Mode: 0o644, SHA256: targetHash, Recoverable: true},
		}, false)
	if rep.ChangedCount != 3 {
		t.Fatalf("expected 3 changes (2 unsupported + 1 mode_changed), got %+v", rep)
	}
}

func TestSnapshot_M081_OpenAndRootValidationErrors(t *testing.T) {
	if _, err := snapshot.Open(""); err == nil {
		t.Fatal("expected error on empty snapshot dir")
	}
	tmp := t.TempDir()
	// Snapshot root overlapping store dir or missing root rejected.
	ws := filepath.Join(tmp, "ws")
	_ = os.MkdirAll(ws, 0o755)
	if _, err := snapshot.ValidateSnapshotRoot(ws, filepath.Join(ws, "store"), nil); !errors.Is(err, snapshot.ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot for overlapping store inside target root, got %v", err)
	}
	if _, err := snapshot.ValidateSnapshotRoot(filepath.Join(tmp, "missing"), filepath.Join(tmp, "snaps"), nil); !errors.Is(err, snapshot.ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot for nonexistent root, got %v", err)
	}
	if _, err := snapshot.ComputeLiveStateDigest(filepath.Join(tmp, "missing"), snapshot.Limits{}); err == nil {
		t.Fatal("expected ComputeLiveStateDigest failure for missing root")
	}
}
