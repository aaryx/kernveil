package tooltrust_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/tooltrust"
)

func TestListDeterministicOrdering(t *testing.T) {
	s, _ := newStore(t)
	for _, name := range []string{"zeta", "alpha", "beta"} {
		if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: name, Fingerprint: fpA}); err != nil {
			t.Fatal(err)
		}
	}
	recs := s.List()
	if len(recs) != 3 || recs[0].ToolName != "alpha" || recs[1].ToolName != "beta" || recs[2].ToolName != "zeta" {
		t.Fatalf("non-deterministic order: %+v", recs)
	}
}

func TestMarkDiscoveredDoesNotOverrideExistingRecords(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	s.MarkDiscovered("srv", "tool", fpB, "p", time.Now())
	if st, rec := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateTrusted || rec.Fingerprint != fpA {
		t.Fatalf("discovery overrode explicit trust: %s %+v", st, rec)
	}
}

func TestBrokenAndSaveOnCorruptStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"records":[],"digest":"nope"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := tooltrust.Open(path)
	if err == nil {
		t.Fatal("expected open error")
	}
	if s.Broken() == nil {
		t.Fatal("expected Broken() to report the integrity failure")
	}
	if err := s.Save(); err == nil {
		t.Fatal("Save must refuse to persist a broken store")
	}
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "s", ToolName: "t", Fingerprint: fpA}); err == nil {
		t.Fatal("Enroll must refuse on a broken store")
	}
	if _, err := s.Revoke("s", "t", "", time.Now()); err == nil {
		t.Fatal("Revoke must refuse on a broken store")
	}
}

func TestDeletedStoreAfterLoadFailsClosed(t *testing.T) {
	s, path := newStore(t)
	if _, err := s.Enroll(tooltrust.EnrollOpts{ServerID: "srv", ToolName: "tool", Fingerprint: fpA}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateTrusted {
		t.Fatalf("expected trusted before deletion, got %s", st)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if st, _ := s.Evaluate("srv", "tool", fpA); st != tooltrust.StateUnavailable {
		t.Fatalf("deleted store must fail closed, got %s", st)
	}
}

func TestRevokedRecordPersistsWithoutFingerprint(t *testing.T) {
	s, path := newStore(t)
	if _, err := s.Revoke("srv", "never-enrolled", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := tooltrust.Open(path)
	if err != nil {
		t.Fatalf("revocation-only store must remain valid: %v", err)
	}
	if st, _ := reopened.Evaluate("srv", "never-enrolled", fpA); st != tooltrust.StateRevoked {
		t.Fatalf("expected persisted REVOKED, got %s", st)
	}
}
