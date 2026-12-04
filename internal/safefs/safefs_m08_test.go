package safefs_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/safefs"
)

func TestSafeFS_Mission08_BoundaryAndErrorPaths(t *testing.T) {
	dir := t.TempDir()

	// SyncParentDir on valid dir vs missing dir.
	if err := safefs.SyncParentDir(dir); err != nil {
		t.Fatalf("SyncParentDir valid dir failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := safefs.SyncParentDir(filepath.Join(dir, "missing")); err == nil {
			t.Fatal("expected SyncParentDir error on missing dir on POSIX")
		}
	}

	// ReadBoundedFile missing, exact limit, and over limit.
	if _, err := safefs.ReadBoundedFile(filepath.Join(dir, "nope"), 64); err == nil {
		t.Fatal("expected ReadBoundedFile error for missing file")
	}
	smallPath := filepath.Join(dir, "small.txt")
	if err := os.WriteFile(smallPath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := safefs.ReadBoundedFile(smallPath, 5); err != nil || string(b) != "hello" {
		t.Fatalf("exact boundary ReadBoundedFile failed: len=%d err=%v", len(b), err)
	}
	if _, err := safefs.ReadBoundedFile(smallPath, 4); !errors.Is(err, safefs.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge at maxBytes+1, got %v", err)
	}

	// RejectDuplicateJSONKeys nested objects, arrays, and malformed JSON.
	for _, bad := range []string{
		`{"arr":[{"x":1,"x":2}]}`,
		`{"a":1} trailing`,
		`{"a":`,
		`[1, 2`,
		``,
	} {
		if err := safefs.RejectDuplicateJSONKeys([]byte(bad)); err == nil {
			t.Fatalf("expected RejectDuplicateJSONKeys error for %q", bad)
		}
	}
	if err := safefs.RejectDuplicateJSONKeys([]byte(`{"arr":[{"x":1},{"y":true}]}`)); err != nil {
		t.Fatalf("expected valid nested array/object JSON to pass, got %v", err)
	}

	// DecodeStrictJSON empty payload.
	var dst map[string]any
	if err := safefs.DecodeStrictJSON(nil, 100, &dst); !errors.Is(err, safefs.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge on empty JSON payload, got %v", err)
	}

	// WriteExclusiveFile into missing parent fails cleanly.
	if err := safefs.WriteExclusiveFile(filepath.Join(dir, "missing", "x"), []byte("x"), 0o600, true); err == nil {
		t.Fatal("expected WriteExclusiveFile error on missing dir")
	}

	// WriteAtomicReplace fails when destination directory does not exist.
	if err := safefs.WriteAtomicReplace(filepath.Join(dir, "missing", "target"), []byte("x"), 0o600, ""); err == nil {
		t.Fatal("expected WriteAtomicReplace error on missing dir")
	}

	// Cross-handle LockFile timeout returns ErrLocked when lock is held.
	lkPath := filepath.Join(dir, "contend.lock")
	fl1, err := safefs.LockFile(lkPath, time.Second)
	if err != nil {
		t.Fatalf("initial LockFile failed: %v", err)
	}
	defer func() { _ = fl1.Close() }()
	// Note: POSIX fcntl/flock is per-OFD vs per-inode; Windows LockFileEx is per-handle,
	// so opening a second handle on Windows contends within the same process. On Linux,
	// flock() is per open file description so two os.Open calls also contend.
	fl2, err := safefs.LockFile(lkPath, 60*time.Millisecond)
	if !errors.Is(err, safefs.ErrLocked) {
		if fl2 != nil {
			_ = fl2.Close()
		}
		t.Fatalf("expected ErrLocked while lock held, got %v", err)
	}
	_ = strings.TrimSpace
}
