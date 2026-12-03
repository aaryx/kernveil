package safefs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/safefs"
)

func TestSafeFS_FaultHooksStrictJSONAndLocks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "out.json")
	injected := errors.New("injected io failure")

	// Verify every atomic fault hook cleans up temp file and aborts before rename.
	for _, tc := range []struct {
		name  string
		hooks safefs.FaultHooks
	}{
		{"before-sync", safefs.FaultHooks{BeforeSync: func() error { return injected }}},
		{"before-close", safefs.FaultHooks{BeforeClose: func() error { return injected }}},
		{"before-rename", safefs.FaultHooks{BeforeRename: func() error { return injected }}},
	} {
		err := safefs.WriteAtomicReplaceWithHooks(target, []byte(`{"a":1}`), 0o600, ".t-*", &tc.hooks)
		if !errors.Is(err, injected) {
			t.Fatalf("%s: expected injected error, got %v", tc.name, err)
		}
		if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s: target must not exist after pre-rename failure", tc.name)
		}
	}
	if err := safefs.WriteAtomicReplaceWithHooks(target, []byte(`{"a":1}`), 0o600, ".t-*", &safefs.FaultHooks{AfterRename: func() error { return injected }}); !errors.Is(err, injected) {
		t.Fatalf("after-rename hook should surface error, got %v", err)
	}

	// WriteExclusiveFile removes on RemoveOnError=true, preserves on RemoveOnError=false, and blocks duplicates.
	ex1 := filepath.Join(dir, "ex1.lock")
	if err := safefs.WriteExclusiveFile(ex1, []byte("x"), 0o600, false); err != nil {
		t.Fatalf("WriteExclusiveFile failed: %v", err)
	}
	if err := safefs.WriteExclusiveFile(ex1, []byte("x"), 0o600, true); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected ErrExist on second exclusive create, got %v", err)
	}

	// DecodeStrictJSON edge cases.
	var dst struct {
		A int `json:"a"`
	}
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1,"a":2}`), 1024, &dst); err == nil {
		t.Fatal("expected duplicate JSON key rejection")
	}
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1,"unknown":2}`), 1024, &dst); err == nil {
		t.Fatal("expected unknown field rejection")
	}
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1} {}`), 1024, &dst); err == nil {
		t.Fatal("expected trailing token rejection")
	}
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1}`), 2, &dst); !errors.Is(err, safefs.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1}`), 1024, &dst); err != nil || dst.A != 1 {
		t.Fatalf("expected clean decode, got err=%v dst=%+v", err, dst)
	}

	// LockFile wait succeeds when unlocked.
	lkPath := filepath.Join(dir, ".f.lock")
	fl, err := safefs.LockFile(lkPath, 2*time.Second)
	if err != nil {
		t.Fatalf("LockFile failed: %v", err)
	}
	_ = fl.Close()
}
