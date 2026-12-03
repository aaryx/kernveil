package audit

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestAuditWriterLockHelperProcess(t *testing.T) {
	if os.Getenv("KERNVEIL_AUDIT_LOCK_HELPER") != "1" {
		return
	}
	path := os.Getenv("KERNVEIL_AUDIT_LOCK_PATH")
	if path == "" {
		os.Exit(2)
	}
	j, err := OpenJournal(path, nil)
	if err != nil {
		// Expected fail-closed ErrJournalLocked when another process holds the lock.
		os.Exit(42)
	}
	_ = j.Close()
	os.Exit(0)
}

func TestOpenJournalCrossProcessWriterLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	j1, err := OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal parent: %v", err)
	}
	defer func() { _ = j1.Close() }()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestAuditWriterLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"KERNVEIL_AUDIT_LOCK_HELPER=1",
		"KERNVEIL_AUDIT_LOCK_PATH="+path,
	)
	err = cmd.Run()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 42 {
		t.Fatalf("expected child process to fail closed with exit 42 (ErrJournalLocked), got err=%v", err)
	}

	if err := j1.Close(); err != nil {
		t.Fatalf("close j1: %v", err)
	}

	cmd2 := exec.Command(exe, "-test.run=^TestAuditWriterLockHelperProcess$")
	cmd2.Env = append(os.Environ(),
		"KERNVEIL_AUDIT_LOCK_HELPER=1",
		"KERNVEIL_AUDIT_LOCK_PATH="+path,
	)
	if out, err := cmd2.CombinedOutput(); err != nil {
		t.Fatalf("expected child process to acquire lock after parent close, got err=%v out=%s", err, string(out))
	}
}
