package snapshot_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/snapshot"
)

func TestSnapshot_OpenDirDiffTwoSnapshotsAndQuotas(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(ws, "a.txt"), []byte("hello\n"), 0o600)

	st, err := snapshot.Open(filepath.Join(dir, "snaps"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Dir() == "" {
		t.Fatal("expected non-empty Dir()")
	}
	s1, err := st.Create(snapshot.CreateInput{TargetRoot: ws, Label: "s1", Now: now})
	if err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(filepath.Join(ws, "a.txt"), []byte("hello-v2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "b.txt"), []byte("added\n"), 0o600)
	s2, err := st.Create(snapshot.CreateInput{TargetRoot: ws, Label: "s2", Now: now.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}

	diff, err := st.Diff(s1.SnapshotID, s2.SnapshotID, false)
	if err != nil || len(diff.Entries) < 2 {
		t.Fatalf("Diff between s1 and s2 failed: err=%v diff=%+v", err, diff)
	}
	if got, err := st.Get(s1.SnapshotID); err != nil || got.SnapshotID != s1.SnapshotID {
		t.Fatalf("Get failed: err=%v got=%+v", err, got)
	}
	if _, err := st.Get("bad-id"); err == nil {
		t.Fatal("expected invalid snapshot id error")
	}
	if list, err := st.List(); err != nil || len(list) != 2 {
		t.Fatalf("List failed: err=%v len=%d", err, len(list))
	}

	// Quota enforcement: MaxFiles=1 fails closed.
	if _, err := st.Create(snapshot.CreateInput{
		TargetRoot: ws, Limits: snapshot.Limits{MaxFiles: 1}, Now: now,
	}); err == nil {
		t.Fatal("expected ErrLimitExceeded on MaxFiles=1")
	}
}
