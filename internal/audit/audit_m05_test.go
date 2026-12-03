package audit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenJournalExclusiveWriterLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	j1, err := OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal j1: %v", err)
	}
	defer func() { _ = j1.Close() }()

	_, err = OpenJournal(path, nil)
	if !errors.Is(err, ErrJournalLocked) {
		t.Fatalf("expected ErrJournalLocked for concurrent writer, got %v", err)
	}

	if err := j1.Close(); err != nil {
		t.Fatalf("close j1: %v", err)
	}

	j2, err := OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal j2 after close: %v", err)
	}
	defer func() { _ = j2.Close() }()
	if j2.LedgerID() == "" || j2.LedgerID() != j1.LedgerID() {
		t.Fatalf("ledger id not preserved across reopen: j1=%q j2=%q", j1.LedgerID(), j2.LedgerID())
	}
}

func TestAuditSchemaV4BackwardCompatibilityAndSearch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	// Seed a legacy SchemaVersion=1 record and SchemaVersion=3 record before appending v4.
	r1 := Record{
		SchemaVersion:  LegacySchemaVersion,
		Sequence:       1,
		EventID:        "00112233445566778899aabbccddeeff",
		SessionID:      "kvs-1111222233334444",
		TimestampUTC:   "2026-11-01T12:00:00Z",
		ActionCategory: "mcp_tool_call",
		TargetIdentity: "fs/read",
		Decision:       "ALLOW",
		ReasonCode:     "OK",
		Outcome:        OutcomeSucceeded,
		Mode:           "enforce",
		PrevHash:       GenesisPrevHash,
	}
	h1, err := computeRecordHash(r1)
	if err != nil {
		t.Fatalf("computeRecordHash v1: %v", err)
	}
	r1.RecordHash = h1

	r2 := Record{
		SchemaVersion:  SchemaVersionV3,
		Sequence:       2,
		EventID:        "112233445566778899aabbccddeeff00",
		SessionID:      "kvs-1111222233334444",
		RequestID:      "kva-aabbccddeeff0011",
		TimestampUTC:   "2026-11-01T12:00:01Z",
		ActionCategory: "approval",
		TargetIdentity: "recover",
		Decision:       "ALLOW",
		ReasonCode:     "APPROVED",
		Outcome:        OutcomeCapabilityClaimed,
		Mode:           "enforce",
		KeyID:          "kvid-001122334455",
		CapabilityID:   "kvc-001122334455",
		ApprovalID:     "kva-aabbccddeeff0011",
		ActionDigest:   strings.Repeat("a", 64),
		PrevHash:       r1.RecordHash,
	}
	h2, err := computeRecordHash(r2)
	if err != nil {
		t.Fatalf("computeRecordHash v3: %v", err)
	}
	r2.RecordHash = h2

	b1, _ := json.Marshal(r1)
	b2, _ := json.Marshal(r2)
	if err := os.WriteFile(path, append(append(b1, '\n'), append(b2, '\n')...), 0o600); err != nil {
		t.Fatalf("seed historical audit file: %v", err)
	}

	j, err := OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal over mixed v1/v3 journal: %v", err)
	}
	defer func() { _ = j.Close() }()

	rec3, err := j.Append(context.Background(), EventInput{
		SessionID:      "kvs-1111222233334444",
		RequestID:      "kva-aabbccddeeff0011",
		ActionCategory: "filesystem_recovery",
		TargetIdentity: "/workspace",
		Decision:       "ALLOW",
		ReasonCode:     "RECOVERED",
		Outcome:        OutcomeRecoveryApplied,
		Mode:           "enforce",
		SnapshotID:     "kvsnap-00112233",
		RecoveryPlanID: "kvplan-00112233",
	})
	if err != nil {
		t.Fatalf("append v4: %v", err)
	}
	if rec3.SchemaVersion != RecordSchemaVersion || rec3.Sequence != 3 || rec3.LedgerID == "" {
		t.Fatalf("unexpected v4 record: %+v", rec3)
	}

	vr, err := VerifyFile(path)
	if err != nil || !vr.Valid || vr.RecordCount != 3 || vr.HeadSequence != 3 {
		t.Fatalf("VerifyFile mixed chain failed: vr=%+v err=%v", vr, err)
	}

	found, err := SearchFile(path, QueryFilter{RecoveryPlanID: "kvplan-00112233", SnapshotID: "kvsnap-00112233"})
	if err != nil || len(found) != 1 || found[0].EventID != rec3.EventID {
		t.Fatalf("SearchFile failed: len=%d err=%v", len(found), err)
	}
}

func TestJournalRotatePreservesSegmentContinuity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	j, err := OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal: %v", err)
	}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	j.now = func() time.Time { return t0 }
	defer func() { _ = j.Close() }()

	if _, err := j.Append(context.Background(), EventInput{
		SessionID:      "kvs-1122334455667788",
		ActionCategory: "mcp_tool_call",
		TargetIdentity: "demo",
		Decision:       "ALLOW",
		ReasonCode:     "OK",
		Outcome:        OutcomeSucceeded,
		Mode:           "enforce",
	}); err != nil {
		t.Fatalf("append 1: %v", err)
	}

	summary, contRec, err := j.Rotate(context.Background(), "size_threshold")
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if summary.HeadSequence != 1 || contRec.Outcome != OutcomeJournalRotated {
		t.Fatalf("unexpected rotate summary=%+v cont=%+v", summary, contRec)
	}

	if _, err := j.Append(context.Background(), EventInput{
		SessionID:      "kvs-1122334455667788",
		ActionCategory: "mcp_tool_call",
		TargetIdentity: "after_rotate",
		Decision:       "ALLOW",
		ReasonCode:     "OK",
		Outcome:        OutcomeSucceeded,
		Mode:           "enforce",
	}); err != nil {
		t.Fatalf("append 2 after rotate: %v", err)
	}

	total, results, err := VerifySegmentContinuity(path)
	if err != nil {
		t.Fatalf("VerifySegmentContinuity: %v", err)
	}
	if len(results) != 2 || total != 3 {
		t.Fatalf("expected 2 segments and 3 total records, got %d segments total=%d", len(results), total)
	}
}
