package safefs_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/safefs"
)

func TestSafeFS_AtomicFaultInjectionAndStrictJSON(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.json")
	if err := safefs.WriteAtomicReplace(target, []byte(`{"v":1}`), 0o600, ".st-*"); err != nil {
		t.Fatal(err)
	}

	// Simulate crash before Rename -> original target must remain untouched cleanly.
	boom := errors.New("simulated crash before rename")
	err := safefs.WriteAtomicReplaceWithHooks(target, []byte(`{"v":2}`), 0o600, ".st-*", &safefs.FaultHooks{
		BeforeRename: func() error { return boom },
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected simulated crash error, got %v", err)
	}
	got, err := safefs.ReadBoundedFile(target, 1024)
	if err != nil || string(got) != `{"v":1}` {
		t.Fatalf("expected original content preserved after crash, got %q err=%v", got, err)
	}

	// Simulate disk full / sync failure before rename.
	err = safefs.WriteAtomicReplaceWithHooks(target, []byte(`{"v":3}`), 0o600, ".st-*", &safefs.FaultHooks{
		BeforeSync: func() error { return errors.New("ENOSPC") },
	})
	if err == nil {
		t.Fatal("expected sync failure error")
	}
	got2, _ := safefs.ReadBoundedFile(target, 1024)
	if string(got2) != `{"v":1}` {
		t.Fatalf("expected original content preserved on sync failure, got %q", got2)
	}

	// Exclusive file create refuses duplicate.
	excl := filepath.Join(dir, "claim.lock")
	if err := safefs.WriteExclusiveFile(excl, []byte("first"), 0o600, false); err != nil {
		t.Fatal(err)
	}
	if err := safefs.WriteExclusiveFile(excl, []byte("second"), 0o600, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected os.ErrExist on duplicate exclusive create, got %v", err)
	}

	// Strict JSON rejects duplicate keys and trailing tokens.
	var obj map[string]int
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1,"a":2}`), 1024, &obj); err == nil {
		t.Fatal("expected duplicate JSON key rejection")
	}
	if err := safefs.DecodeStrictJSON([]byte(`{"a":1}{}`), 1024, &obj); err == nil {
		t.Fatal("expected trailing token rejection")
	}
}

func TestSafeFS_LockHelperProcess(t *testing.T) {
	if os.Getenv("KERNVEIL_SAFEFS_LOCK_HELPER") != "1" {
		return
	}
	lp := os.Getenv("KERNVEIL_LOCK_PATH")
	l, err := safefs.TryLockFile(lp)
	if err != nil {
		if errors.Is(err, safefs.ErrLocked) {
			os.Exit(20)
		}
		os.Exit(21)
	}
	_ = l.Close()
	os.Exit(0)
}

func TestSafeFS_CrossProcessExclusiveLock(t *testing.T) {
	lp := filepath.Join(t.TempDir(), "writer.lock")
	l, err := safefs.TryLockFile(lp)
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSafeFS_LockHelperProcess$")
	cmd.Env = append(os.Environ(), "KERNVEIL_SAFEFS_LOCK_HELPER=1", "KERNVEIL_LOCK_PATH="+lp)
	if err := cmd.Run(); err == nil {
		t.Fatal("expected child process to observe ErrLocked while parent holds lock")
	} else {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 20 {
			t.Fatalf("expected child exit 20 (ErrLocked), got %v", err)
		}
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	// After release, child acquires cleanly!
	cmd2 := exec.Command(os.Args[0], "-test.run=^TestSafeFS_LockHelperProcess$")
	cmd2.Env = append(os.Environ(), "KERNVEIL_SAFEFS_LOCK_HELPER=1", "KERNVEIL_LOCK_PATH="+lp)
	if err := cmd2.Run(); err != nil {
		t.Fatalf("expected child process to succeed after lock release: %v", err)
	}
	_ = time.Millisecond
}
