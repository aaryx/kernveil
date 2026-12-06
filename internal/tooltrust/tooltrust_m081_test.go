package tooltrust

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/fingerprint"
)

func TestToolTrust_M081_ValidationReloadCorruptionAndConflictRefusal(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	fp := strings.Repeat("a", 64)
	fp2 := strings.Repeat("b", 64)

	for _, bad := range []Record{
		{ServerID: "", ToolName: "t", State: StateTrusted, Fingerprint: fp, ProfileVersion: fingerprint.ProfileVersion},
		{ServerID: "s", ToolName: "t", State: State("BOGUS")},
		{ServerID: "s", ToolName: "t", State: StateTrusted, Fingerprint: "short", ProfileVersion: fingerprint.ProfileVersion},
		{ServerID: "s", ToolName: "t", State: StateTrusted, Fingerprint: fp, ProfileVersion: "v0"},
	} {
		if err := validateRecord(bad); err == nil {
			t.Errorf("validateRecord accepted invalid record %+v", bad)
		}
	}

	tmp := t.TempDir()
	path := filepath.Join(tmp, "trust.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := st.Evaluate("s1", "t1", fp); st != StateUnknown {
		t.Fatalf("expected StateUnknown, got %s", st)
	}
	if _, err := st.Enroll(EnrollOpts{ServerID: "s1", ToolName: "t1", Fingerprint: fp, Now: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	// Enrolling different fingerprint without Replace must fail closed.
	if _, err := st.Enroll(EnrollOpts{ServerID: "s1", ToolName: "t1", Fingerprint: fp2, Replace: false, Now: now}); err == nil {
		t.Fatal("expected conflict error on different fingerprint without Replace=true")
	}
	// Revoking an unrecorded tool proactively records a REVOKED tombstone; empty serverID is rejected.
	if rec, rerr := st.Revoke("s1", "missing", "proactive block", now); rerr != nil || rec.State != StateRevoked {
		t.Fatalf("expected proactive REVOKED record, got rec=%+v err=%v", rec, rerr)
	}
	if _, rerr := st.Revoke("", "missing", "bad", now); rerr == nil {
		t.Fatal("expected Revoke failure for empty serverID")
	}

	// Corrupting the persisted trust store triggers reload failure -> StateUnavailable fail closed.
	_ = os.WriteFile(path, []byte(`{"schema_version":99,"records":[]}`), 0o600)
	if stEval, _ := st.Evaluate("s1", "t1", fp); stEval != StateUnavailable {
		t.Fatalf("expected StateUnavailable after store corruption, got %s", stEval)
	}
	if _, err := st.Enroll(EnrollOpts{ServerID: "s1", ToolName: "t2", Fingerprint: fp}); !errors.Is(err, ErrTrustStoreCorrupt) {
		t.Fatalf("expected ErrTrustStoreCorrupt on Enroll after corruption, got %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st2.Enroll(EnrollOpts{ServerID: "s1", ToolName: "t1", Fingerprint: fp, Now: now})
	_ = st2.Save()
	_ = os.Remove(path)
	if got, _ := st2.Evaluate("s1", "t1", fp); got != StateUnavailable {
		t.Fatalf("expected StateUnavailable after previously persisted file disappeared, got %s", got)
	}
}
