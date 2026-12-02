package tooltrust_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/tooltrust"
)

const (
	fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func newStore(t *testing.T) (*tooltrust.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trust.json")
	s, err := tooltrust.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestStateMachine_UnknownAndDiscoveredAreNotTrusted(t *testing.T) {
	s, _ := newStore(t)
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateUnknown {
		t.Fatalf("expected UNKNOWN, got %s", st)
	}
	s.MarkDiscovered("srv", "tool", fpA, "p1", time.Now())
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateDiscovered {
		t.Fatalf("expected DISCOVERED, got %s", st)
	}
}

func TestStateMachine_TrustedExactFingerprintOnly(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateTrusted {
		t.Fatalf("expected TRUSTED, got %s", st)
	}
	if st, _ := s.Evaluate("srv", "tool", fpB); st != tooltrust.StateChanged {
		t.Fatalf("expected CHANGED on fingerprint drift, got %s", st)
	}
	if st, _ := s.Evaluate("other-srv", "tool", fpA); st != tooltrust.StateUnknown {
		t.Fatalf("trust leaked across server identity: %s", st)
	}
}

func TestStateMachine_RevokedCannotAuthorize(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Revoke("srv", "tool", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateRevoked {
		t.Fatalf("expected REVOKED, got %s", st)
	}
	// Re-enrollment is an explicit administrative action and must still require intent.
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA, Replace: true}); err != nil {
		t.Fatalf("explicit re-enrollment after revocation failed: %v", err)
	}
}

func TestEnroll_RefusesSilentOverwriteAndInvalidFingerprint(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpB}); err == nil {
		t.Fatal("expected refusal to silently overwrite an existing trust binding")
	}
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "t2", Fingerprint: "nothex"}); err == nil {
		t.Fatal("expected invalid fingerprint rejection")
	}
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "", ToolName: "t2", Fingerprint: fpA}); err == nil {
		t.Fatal("expected missing server id rejection")
	}
}

func TestPersistence_RoundTripAndRestart(t *testing.T) {
	s, path := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{
		ServerID: "srv", ToolName: "tool", Fingerprint: fpA, PolicyVersion: "p1", Note: "reviewed",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	reopened, err := tooltrust.Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if st, _ := reopened.Evaluate("srv", "tool", fpA); st != tooltrust.StateTrusted {
		t.Fatalf("trust did not survive restart: %s", st)
	}
	if len(reopened.List()) != 1 {
		t.Fatalf("expected 1 record, got %d", len(reopened.List()))
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("trust store permissions are too open: %v", info.Mode().Perm())
		}
	}
}

func TestCorruption_FailsClosed(t *testing.T) {
	cases := map[string]func(string) error{
		"truncated": func(p string) error { return os.WriteFile(p, []byte(`{"schema_version":1,"records":[`), 0o600) },
		"bad digest": func(p string) error {
			return os.WriteFile(p, []byte(`{"schema_version":1,"records":[],"digest":"sha256:deadbeef"}`), 0o600)
		},
		"unsupported schema": func(p string) error {
			return os.WriteFile(p, []byte(`{"schema_version":99,"records":[],"digest":""}`), 0o600)
		},
		"empty file": func(p string) error { return os.WriteFile(p, nil, 0o600) },
	}
	for name, mutate := range cases {
		dir := t.TempDir()
		path := filepath.Join(dir, "trust.json")
		if err := mutate(path); err != nil {
			t.Fatal(err)
		}
		st, err := tooltrust.Open(path)
		if err == nil {
			t.Fatalf("%s: expected integrity error", name)
		}
		state, _ := st.Evaluate("srv", "tool", fpA)
		if state != tooltrust.StateUnavailable {
			t.Fatalf("%s: corrupt store must fail closed, got %s", name, state)
		}
	}
}

func TestReload_OutOfBandRevocationTakesEffect(t *testing.T) {
	s, path := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	admin, err := tooltrust.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Revoke("srv", "tool", "admin revoke", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := admin.Save(); err != nil {
		t.Fatal(err)
	}
	// Ensure filesystem timestamp resolution does not hide the change.
	time.Sleep(15 * time.Millisecond)

	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateRevoked {
		t.Fatalf("in-session reload did not observe revocation: %s", st)
	}
}

func TestReload_CorruptedStoreFailsClosedMidSession(t *testing.T) {
	s, path := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateTrusted {
		t.Fatalf("expected TRUSTED before corruption, got %s", st)
	}
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"records":[],"digest":"sha256:bad"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateUnavailable {
		t.Fatalf("corrupted trust store must yield UNAVAILABLE, got %s", st)
	}
}

func FuzzTrustRecordDecoding(f *testing.F) {
	f.Add(`{"schema_version":1,"records":[],"digest":""}`)
	f.Add(`not json`)
	f.Add(`{"schema_version":1,"records":[{"server_id":"s","tool_name":"t","state":"TRUSTED","fingerprint":""}],"digest":"x"}`)
	dir := f.TempDir()
	path := filepath.Join(dir, "trust.json")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 1<<16 {
			return
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			return
		}
		st, err := tooltrust.Open(path)
		if err != nil {
			state, _ := st.Evaluate("s", "t", fpA)
			if state != tooltrust.StateUnavailable {
				t.Fatalf("corrupt store did not fail closed: %s", state)
			}
			return
		}
		state, _ := st.Evaluate("s", "t", fpA)
		if state == tooltrust.StateTrusted {
			// A trusted state is only possible with a complete, digest-consistent record.
			if !strings.Contains(data, "TRUSTED") {
				t.Fatalf("trusted state without a trusted record")
			}
		}
	})
}
