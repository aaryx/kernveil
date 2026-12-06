package incident

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/checkpoint"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestIncident_M081_CheckpointErrorsAndSubsystemClassification(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	jPath := filepath.Join(tmp, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-1", ActionCategory: "recovery", TargetIdentity: "ws", Decision: "ALLOW", ReasonCode: "OK", Outcome: "APPLIED",
	})
	_ = j.Close()

	kr, err := keyring.Open(filepath.Join(tmp, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	krec, err := kr.InitWithPurpose("audit-authority", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatal(err)
	}
	cpPath := filepath.Join(tmp, "cp.json")
	if _, err := checkpoint.Create(jPath, kr, "audit-authority", krec.KeyID, cpPath, now); err != nil {
		t.Fatal(err)
	}

	// 1. Checkpoint without keyring -> ClassAuditIntegrityAlert.
	rep, err := Reconstruct(ReconstructInput{JournalPath: jPath, CheckpointPath: cpPath, Now: now})
	if err == nil || rep.Classification != ClassAuditIntegrityAlert {
		t.Fatalf("expected ClassAuditIntegrityAlert without keyring, got class=%s err=%v", rep.Classification, err)
	}

	// 2. Corrupt checkpoint JSON -> ClassAuditIntegrityAlert.
	badCPPath := filepath.Join(tmp, "bad-cp.json")
	_ = os.WriteFile(badCPPath, []byte("{bad"), 0o600)
	rep2, err := Reconstruct(ReconstructInput{JournalPath: jPath, CheckpointPath: badCPPath, KeyringStore: kr, Now: now})
	if err == nil || rep2.Classification != ClassAuditIntegrityAlert {
		t.Fatalf("expected ClassAuditIntegrityAlert on corrupt checkpoint, got class=%s err=%v", rep2.Classification, err)
	}

	// 3. Valid checkpoint succeeds cleanly.
	rep3, err := Reconstruct(ReconstructInput{JournalPath: jPath, CheckpointPath: cpPath, KeyringStore: kr, Now: now})
	if err != nil || !rep3.CheckpointVerified {
		t.Fatalf("expected CheckpointVerified on valid reconstruction, got %+v err=%v", rep3, err)
	}

	// 4. Corrupt audit chain fails closed with ClassAuditIntegrityAlert.
	badJPath := filepath.Join(tmp, "tampered.jsonl")
	rawJ, _ := os.ReadFile(jPath)
	_ = os.WriteFile(badJPath, []byte(string(rawJ)+"{corrupt\n"), 0o600)
	rep4, err := Reconstruct(ReconstructInput{JournalPath: badJPath, Now: now})
	if err == nil || rep4.Classification != ClassAuditIntegrityAlert {
		t.Fatalf("expected ClassAuditIntegrityAlert on corrupt journal, got class=%s err=%v", rep4.Classification, err)
	}

	// 5. Subsystem classification helper coverage.
	for _, cat := range []string{"mcp", "recovery", "confined_exec", "supply_chain", "authorization", "unknown_cat"} {
		if got := classifySubsystem(audit.Record{ActionCategory: cat}); got == "" {
			t.Errorf("empty classifySubsystem(%q)", cat)
		}
	}
}
