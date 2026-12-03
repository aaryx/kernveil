//go:build linux

package snapshot

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSnapshotLinuxFIFOSpecialNodesNeverHangOrCopy(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "regular.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(ws, "named.pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// Default mode classifies FIFO as UNSUPPORTED without blocking on open().
	m, err := store.Create(CreateInput{TargetRoot: ws})
	if err != nil {
		t.Fatalf("Create with FIFO failed: %v", err)
	}
	if m.UnsupportedCnt != 1 || m.FileCount != 1 || m.VerifiedClean {
		t.Fatalf("expected UnsupportedCnt=1 FileCount=1 VerifiedClean=false, got %+v", m)
	}

	// RejectSpecials=true fails closed on FIFO.
	if _, err := store.Create(CreateInput{TargetRoot: ws, RejectSpecials: true}); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot with RejectSpecials=true on FIFO, got %v", err)
	}

	// Real POSIX symlink escape attempt outside enrolled root must fail/never copy.
	outside := t.TempDir()
	secret := filepath.Join(outside, "host-secret.txt")
	if err := os.WriteFile(secret, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symWS := t.TempDir()
	if err := os.Symlink(secret, filepath.Join(symWS, "escape")); err != nil {
		t.Fatalf("Symlink on Linux failed: %v", err)
	}
	if _, err := store.Create(CreateInput{TargetRoot: symWS, RejectSpecials: true}); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("expected ErrInvalidRoot on Linux symlink, got %v", err)
	}
}
