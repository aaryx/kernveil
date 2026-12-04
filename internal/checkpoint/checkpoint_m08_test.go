package checkpoint_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/checkpoint"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestCheckpoint_Mission08_HistoryVerificationMatrix(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	kr, err := keyring.Open(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	kMeta, err := kr.InitWithPurpose("cp-1", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatal(err)
	}

	jPath := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Sequence=0 empty ledger checkpoint verifies cleanly against empty journal.
	_ = j.Close()
	cpZero, err := checkpoint.Create(jPath, kr, "cp-1", kMeta.KeyID, filepath.Join(dir, "cp-zero.json"), now)
	if err != nil {
		t.Fatalf("Create zero checkpoint failed: %v", err)
	}
	hZero, err := checkpoint.VerifyJournalHistory(jPath, cpZero, kr, false)
	if err != nil || !hZero.Valid || hZero.DivergenceStatus != checkpoint.StatusVerified {
		t.Fatalf("empty journal verification failed: %+v err=%v", hZero, err)
	}

	// Write 3 records and capture checkpoint.
	j, err = audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := j.Append(nil, audit.EventInput{
			SessionID:      "kvs-m08",
			ActionCategory: "exec",
			TargetIdentity: "tool",
			Decision:       "ALLOW",
			ReasonCode:     "OK",
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()

	cpPath := filepath.Join(dir, "cp-3.json")
	cp3, err := checkpoint.Create(jPath, kr, "cp-1", kMeta.KeyID, cpPath, now)
	if err != nil {
		t.Fatalf("Create seq=3 failed: %v", err)
	}
	loaded, err := checkpoint.LoadAndVerify(cpPath, kr, false)
	if err != nil || loaded.CheckpointID != cp3.CheckpointID {
		t.Fatalf("LoadAndVerify failed: %v", err)
	}
	hOK, err := checkpoint.VerifyJournalHistory(jPath, cp3, kr, false)
	if err != nil || !hOK.Valid {
		t.Fatalf("VerifyJournalHistory valid failed: %+v err=%v", hOK, err)
	}

	// 1. Tampered checkpoint signature rejected.
	badCP := cp3
	badCP.SignatureB64 = strings.Repeat("A", len(cp3.SignatureB64))
	if res, err := checkpoint.VerifyJournalHistory(jPath, badCP, kr, false); err == nil || res.DivergenceStatus != checkpoint.StatusCheckpointBad {
		t.Fatalf("expected StatusCheckpointBad, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 2. Truncated journal (rewrite with fewer records from fresh journal with same ledger-id via manual truncation).
	rawLines, _ := os.ReadFile(jPath)
	lines := strings.Split(strings.TrimSpace(string(rawLines)), "\n")
	truncPath := filepath.Join(dir, "trunc.jsonl")
	_ = os.WriteFile(truncPath, []byte(lines[0]+"\n"), 0o600)
	_ = os.WriteFile(truncPath+".ledger-id", []byte(cp3.LedgerID+"\n"), 0o600)
	if res, err := checkpoint.VerifyJournalHistory(truncPath, cp3, kr, false); !errors.Is(err, checkpoint.ErrTruncatedHistory) || res.DivergenceStatus != checkpoint.StatusTruncatedHistory {
		t.Fatalf("expected ErrTruncatedHistory, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 3. Rewritten divergent ledger (different chain values with matching sequence count).
	altPath := filepath.Join(dir, "alt.jsonl")
	jAlt, err := audit.OpenJournal(altPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, _ = jAlt.Append(nil, audit.EventInput{SessionID: "alt", ActionCategory: "exec", TargetIdentity: "t", Decision: "DENY", ReasonCode: "ALT"})
	}
	_ = jAlt.Close()
	if res, err := checkpoint.VerifyJournalHistory(altPath, cp3, kr, false); !errors.Is(err, checkpoint.ErrLedgerMismatch) || res.DivergenceStatus != checkpoint.StatusLedgerMismatch {
		t.Fatalf("expected ErrLedgerMismatch, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 4. Tampered checkpoint missing file rejected cleanly.
	if _, err := checkpoint.LoadAndVerify(filepath.Join(dir, "missing.json"), kr, false); err == nil {
		t.Fatal("expected LoadAndVerify missing file error")
	}
}
