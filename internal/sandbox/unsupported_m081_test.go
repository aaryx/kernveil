//go:build !linux || !amd64

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnsupportedPlatform_FailClosedContractsAndSessionOwnership(t *testing.T) {
	caps := DetectCapabilities()
	if caps.Supported() {
		t.Fatalf("expected Supported() == false on non-linux/amd64")
	}
	if !strings.Contains(caps.Describe(), "unsupported") && !strings.Contains(caps.Note, "fail closed") {
		t.Logf("note=%q describe=%q", caps.Note, caps.Describe())
	}

	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	_ = os.MkdirAll(ws, 0o755)
	prof := Profile{
		SchemaVersion:      ProfileSchemaVersion,
		Name:               "m081-port",
		Mode:               ModeConfined,
		WorkDir:            "/srv/ws",
		ReadRoots:          []string{"/srv/ws"},
		WriteRoots:         []string{"/srv/ws/out"},
		ExecRoots:          []string{"/bin"},
		AllowedExecutables: []string{"/bin/sh"},
		EnvAllowlist:       []string{"PATH"},
		Network:            NetworkDisabled,
		TimeoutSeconds:     30,
		RequiredControls:   MandatoryControls(),
	}
	_, prepErr := Prepare(Request{Profile: prof, Executable: "/bin/sh"})
	var uerr *UnsupportedError
	if !errors.As(prepErr, &uerr) {
		t.Fatalf("expected *UnsupportedError from Prepare, got %v", prepErr)
	}

	cp, launchRes, scErr := StartConfined(context.Background(), Request{
		Profile:    prof,
		Executable: "/bin/sh",
		StateDir:   filepath.Join(tmp, "sessions"),
	})
	if cp != nil || !errors.As(scErr, &uerr) || launchRes.ReasonCode != ReasonUnsupportedPlatform {
		t.Fatalf("StartConfined must fail closed: cp=%v res=%+v err=%v", cp, launchRes, scErr)
	}

	// ConfinedProcess stub methods never block or panic.
	stub := &ConfinedProcess{res: launchRes}
	if stub.SessionID() != launchRes.SessionID || stub.Stdin() != nil || stub.Stdout() != nil || stub.RecentStderr() != "" || stub.Shutdown() != nil || stub.Result().ReasonCode != ReasonUnsupportedPlatform {
		t.Fatalf("unexpected ConfinedProcess stub behavior")
	}
	select {
	case err := <-stub.WaitDone():
		if err != nil {
			t.Fatalf("expected nil from closed WaitDone, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("WaitDone blocked on unsupported platform")
	}

	if Stage2Main() != 1 {
		t.Fatal("Stage2Main must refuse non-linux execution")
	}
	if KernelBootID() != "" {
		t.Fatal("KernelBootID must be empty off Linux")
	}
	if _, err := ProcessStartTicks(os.Getpid()); err == nil {
		t.Fatal("ProcessStartTicks must fail off Linux")
	}
	if ProcessAlive(0) || ProcessAlive(-1) {
		t.Fatal("invalid PID must report not alive")
	}
	_ = ProcessAlive(os.Getpid())
	if err := TerminateProcess(os.Getpid(), 0); err == nil || !strings.Contains(err.Error(), "identity cannot be verified") {
		t.Fatalf("expected identity verification refusal for startTicks=0, got %v", err)
	}
	if err := TerminateProcess(os.Getpid(), 42); err == nil {
		t.Fatalf("expected unsupported termination refusal, got nil")
	}
	if len(SortedDeniedSyscalls()) == 0 {
		t.Fatal("expected non-empty seccomp unavailable notice")
	}
	if err := EnsureTmpDir(filepath.Join(tmp, "tmp0700")); err != nil {
		t.Fatalf("EnsureTmpDir failed: %v", err)
	}
	_ = EnsureTmpDir("")

	// OwnershipVerified & StopSession refuse unverified or stale session records.
	if ok, _ := OwnershipVerified(SessionRecord{SupervisorPID: 0}); ok {
		t.Fatal("expected OwnershipVerified false for zero pid")
	}
	if ok, _ := OwnershipVerified(SessionRecord{SupervisorPID: os.Getpid(), SupervisorStart: 0}); ok {
		t.Fatal("expected OwnershipVerified false for zero start ticks")
	}
	stateDir := filepath.Join(tmp, "st2")
	_ = WriteSession(stateDir, SessionRecord{
		SessionID:     "kvs-m081-unowned",
		State:         StateRunning,
		SupervisorPID: os.Getpid(),
	})
	if _, err := StopSession(stateDir, "kvs-m081-unowned"); err == nil {
		t.Fatal("StopSession must refuse when supervisor identity cannot be verified")
	}
}
