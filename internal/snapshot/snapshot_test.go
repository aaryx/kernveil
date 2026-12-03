package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateSnapshotRootRejectsUnsafeRoots(t *testing.T) {
	storeDir := filepath.Join(t.TempDir(), "snapshots")
	auditDir := filepath.Join(t.TempDir(), "audit")
	ws := filepath.Join(t.TempDir(), "workspace")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := ValidateSnapshotRoot(string(filepath.Separator), storeDir, nil); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot for filesystem root, got %v", err)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if _, err := ValidateSnapshotRoot(home, storeDir, nil); !errors.Is(err, ErrInvalidRoot) {
			t.Fatalf("expected ErrInvalidRoot for home dir, got %v", err)
		}
	}
	if _, err := ValidateSnapshotRoot(storeDir, storeDir, nil); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot overlapping store dir, got %v", err)
	}
	if _, err := ValidateSnapshotRoot(auditDir, storeDir, []string{auditDir}); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot overlapping audit dir, got %v", err)
	}
	if got, err := ValidateSnapshotRoot(ws, storeDir, []string{auditDir}); err != nil || got == "" {
		t.Fatalf("expected valid workspace root, got %q err=%v", got, err)
	}
}

func TestSnapshotCreateVerifyAndDiff(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("hello v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sub", "b.txt"), []byte("unchanged\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 1, 17, 0, 0, 0, time.UTC)
	m1, err := store.Create(CreateInput{
		TargetRoot: ws,
		SessionID:  "kvs-1122334455667788",
		Label:      "pre-exec",
		Now:        t0,
	})
	if err != nil {
		t.Fatalf("Create m1: %v", err)
	}
	if m1.FileCount != 2 || !m1.VerifiedClean {
		t.Fatalf("unexpected m1: %+v", m1)
	}
	if _, err := store.VerifySnapshot(m1.SnapshotID); err != nil {
		t.Fatalf("VerifySnapshot m1: %v", err)
	}

	// Mutate workspace: modify a.txt, delete nothing, create c.txt.
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("hello v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "c.txt"), []byte("new file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m2, err := store.Create(CreateInput{
		TargetRoot: ws,
		SessionID:  "kvs-1122334455667788",
		Label:      "post-exec",
		Now:        t0.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Create m2: %v", err)
	}

	diff, err := store.Diff(m1.SnapshotID, m2.SnapshotID, false)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if diff.ChangedCount != 2 {
		t.Fatalf("expected 2 changed entries, got %+v", diff)
	}
	changes := map[string]string{}
	for _, d := range diff.Entries {
		changes[d.RelPath] = d.Change
	}
	if changes["a.txt"] != DiffModified || changes["c.txt"] != DiffCreated {
		t.Fatalf("unexpected diff map: %+v", changes)
	}

	// Corrupt stored blob and verify VerifySnapshot fails closed!
	var aDigest string
	for _, e := range m1.Entries {
		if e.RelPath == "a.txt" {
			aDigest = e.SHA256
			break
		}
	}
	blobPath := filepath.Join(store.blobsDir(), aDigest[:2], aDigest)
	if err := os.WriteFile(blobPath, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifySnapshot(m1.SnapshotID); !errors.Is(err, ErrBlobCorrupt) {
		t.Fatalf("expected ErrBlobCorrupt after blob tamper, got %v", err)
	}
}

func TestSnapshotQuotasAndUnsupportedSymlinkRefusal(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "big.bin"), []byte(strings.Repeat("x", 1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(CreateInput{
		TargetRoot: ws,
		Limits:     Limits{MaxFileBytes: 512},
	}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for oversized file, got %v", err)
	}

	// Verify content-addressed blob key equals actual SHA-256.
	ws2 := t.TempDir()
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws2, "normal.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(ws2, "escape")
	if err := os.Symlink(secretFile, linkPath); err == nil {
		m, err := store.Create(CreateInput{TargetRoot: ws2})
		if err != nil {
			t.Fatalf("Create with symlink recorded as UNSUPPORTED should succeed unless RejectSpecials: %v", err)
		}
		if m.UnsupportedCnt != 1 || m.VerifiedClean {
			t.Fatalf("expected UnsupportedCnt=1 & VerifiedClean=false, got %+v", m)
		}
		// Secret bytes outside workspace must NEVER enter blob store.
		sum := sha256.Sum256([]byte("outside-secret"))
		if _, err := store.ReadBlobVerified(hex.EncodeToString(sum[:])); !errors.Is(err, ErrBlobCorrupt) {
			t.Fatalf("secret symlink target must never be copied into blob store")
		}
		// RejectSpecials=true fails closed on symlinks.
		if _, err := store.Create(CreateInput{TargetRoot: ws2, RejectSpecials: true}); !errors.Is(err, ErrInvalidRoot) {
			t.Fatalf("expected ErrInvalidRoot with RejectSpecials=true, got %v", err)
		}
	}
}

func TestIsUnsupportedModeClassifiesSymlinksAndSpecials(t *testing.T) {
	if isUnsupportedMode(0o600) {
		t.Fatalf("regular file mode must not be flagged unsupported")
	}
	for _, m := range []os.FileMode{
		os.ModeSymlink | 0o777,
		os.ModeNamedPipe | 0o600,
		os.ModeSocket | 0o600,
		os.ModeDevice | 0o600,
		os.ModeCharDevice | 0o600,
		os.ModeIrregular | 0o600,
	} {
		if !isUnsupportedMode(m) {
			t.Fatalf("expected special mode %s to be rejected by isUnsupportedMode", m)
		}
	}
}

func TestSnapshotListDiffLiveExcludesAndDepthQuota(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	_ = os.MkdirAll(filepath.Join(ws, "keep"), 0o700)
	_ = os.MkdirAll(filepath.Join(ws, ".git", "objects"), 0o700)
	_ = os.WriteFile(filepath.Join(ws, ".git", "objects", "x"), []byte("ignored"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "keep", "f.txt"), []byte("v1"), 0o600)

	m, err := store.Create(CreateInput{
		TargetRoot: ws,
		Limits:     Limits{ExcludePrefixes: []string{".git"}},
	})
	if err != nil || m.FileCount != 1 {
		t.Fatalf("expected 1 kept file excluding .git, got %+v err=%v", m, err)
	}

	list, err := store.List()
	if err != nil || len(list) != 1 || list[0].SnapshotID != m.SnapshotID {
		t.Fatalf("List unexpected: %+v err=%v", list, err)
	}

	// Mutate live workspace and verify DiffLive detects deleted & mode/content changes.
	_ = os.WriteFile(filepath.Join(ws, "keep", "f.txt"), []byte("v2"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "added.txt"), []byte("added"), 0o600)
	liveDiff, err := store.DiffLive(m.SnapshotID, "", Limits{ExcludePrefixes: []string{".git"}}, true)
	if err != nil || liveDiff.ChangedCount != 2 {
		t.Fatalf("expected DiffLive ChangedCount=2, got %+v err=%v", liveDiff, err)
	}

	// Exceed depth quota.
	deep := filepath.Join(ws, "a", "b", "c")
	_ = os.MkdirAll(deep, 0o700)
	if _, err := store.Create(CreateInput{
		TargetRoot: ws,
		Limits:     Limits{MaxDepth: 2, ExcludePrefixes: []string{".git"}},
	}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded on max depth, got %v", err)
	}
}
