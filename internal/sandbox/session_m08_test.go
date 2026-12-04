package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSession_Mission08_LifecycleListUpdateStopAndCapabilities(t *testing.T) {
	caps := DetectCapabilities()
	if desc := caps.Describe(); !strings.Contains(desc, "CONFINED mode") {
		t.Fatalf("unexpected Describe output: %q", desc)
	}

	stateDir := t.TempDir()
	// Missing stateDir yields nil, nil.
	empty, err := ListSessions(stateDir)
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty ListSessions on uninitialized dir, got %+v err=%v", empty, err)
	}

	if err := WriteSession("", SessionRecord{SessionID: "kvs-m08a1"}); err == nil {
		t.Fatal("expected WriteSession error on empty stateDir")
	}
	if err := WriteSession(stateDir, SessionRecord{SessionID: "../escape"}); err == nil {
		t.Fatal("expected WriteSession error on invalid session id")
	}

	for _, id := range []string{"kvs-m08a1", "kvs-m08b2"} {
		err := WriteSession(stateDir, SessionRecord{
			SessionID:     id,
			State:         StateRunning,
			ProfileName:   "test",
			ProfileDigest: "sha256:abc",
			Executable:    "/bin/sh",
			SupervisorPID: os.Getpid(),
		})
		if err != nil {
			t.Fatalf("WriteSession %s failed: %v", id, err)
		}
	}
	if err := os.WriteFile(filepath.Join(stateDir, "sessions", "corrupt.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}

	listed, err := ListSessions(stateDir)
	if err != nil || len(listed) != 2 {
		t.Fatalf("expected 2 valid sessions from ListSessions, got %d err=%v", len(listed), err)
	}

	updated, err := UpdateSession(stateDir, "kvs-m08a1", UpdateSessionState{
		State:       StateCompleted,
		ReasonCode:  ReasonExited,
		Detail:      "done",
		ExitCode:    0,
		Confined:    true,
		Started:     true,
		CleanupOK:   true,
		WorkloadPID: 4242,
	})
	if err != nil || updated.State != StateCompleted || !updated.CleanupOK || updated.WorkloadPID != 4242 {
		t.Fatalf("UpdateSession failed: %+v err=%v", updated, err)
	}
	if _, err := UpdateSession(stateDir, "kvs-missing9", UpdateSessionState{State: StateCompleted}); err == nil {
		t.Fatal("expected UpdateSession error for missing record")
	}

	// StopSession must refuse when SupervisorStart is zero (ownership unproven).
	if _, err := StopSession(stateDir, "kvs-m08a1"); err == nil || !strings.Contains(err.Error(), "refusing to stop") {
		t.Fatalf("expected ownership refusal from StopSession, got %v", err)
	}
}
