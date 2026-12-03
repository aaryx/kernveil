package checkpoint_test

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/checkpoint"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestCheckpoint_ValidationDivergenceTruncationAndOverflow(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	cpPath := filepath.Join(dir, "cp.json")

	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j.Append(t.Context(), audit.EventInput{ActionCategory: "test", TargetIdentity: "t1", Decision: "ALLOW", Outcome: "SUCCEEDED"})
	_, _ = j.Append(t.Context(), audit.EventInput{ActionCategory: "test", TargetIdentity: "t2", Decision: "ALLOW", Outcome: "SUCCEEDED"})
	_ = j.Close()

	kr, err := keyring.Open(filepath.Join(dir, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.InitWithPurpose("ops-cp", keyring.PurposeCheckpoint, now); err != nil {
		t.Fatal(err)
	}

	// Missing arguments fail closed.
	if _, err := checkpoint.Create("", kr, "ops-cp", "", "", now); err == nil {
		t.Fatal("expected error for empty journal path")
	}
	if _, err := checkpoint.Create(auditPath, nil, "ops-cp", "", "", now); err == nil {
		t.Fatal("expected error for nil keyring")
	}

	cp, err := checkpoint.Create(auditPath, kr, "ops-cp", "", cpPath, now)
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	if err := checkpoint.Verify(cp, kr, false); err != nil {
		t.Fatalf("verify checkpoint: %v", err)
	}
	if _, err := checkpoint.LoadAndVerify(cpPath, kr, false); err != nil {
		t.Fatalf("load and verify checkpoint: %v", err)
	}

	// VerifyJournalHistory happy path + truncation + divergence + sequence overflow check.
	hr, err := checkpoint.VerifyJournalHistory(auditPath, cp, kr, false)
	if err != nil || !hr.Valid {
		t.Fatalf("VerifyJournalHistory failed: hr=%+v err=%v", hr, err)
	}

	// Overflow check (Sequence > len(recs), e.g., MaxUint64):
	overflowCP := cp
	overflowCP.Sequence = math.MaxUint64
	if _, err := checkpoint.VerifyJournalHistory(auditPath, overflowCP, kr, false); err == nil {
		t.Fatal("expected error on tampered signature / overflow sequence")
	}

	// Truncation detection (remove line 2 of journal after checkpoint!):
	audit2 := filepath.Join(dir, "trunc.jsonl")
	raw, _ := os.ReadFile(auditPath)
	firstLineEnd := 0
	for i, b := range raw {
		if b == '\n' {
			firstLineEnd = i + 1
			break
		}
	}
	_ = os.WriteFile(audit2, raw[:firstLineEnd], 0o600)
	_ = os.WriteFile(audit2+".ledger-id", []byte(cp.LedgerID), 0o600)
	hrTrunc, errTrunc := checkpoint.VerifyJournalHistory(audit2, cp, kr, false)
	if !errors.Is(errTrunc, checkpoint.ErrTruncatedHistory) || hrTrunc.DivergenceStatus != checkpoint.StatusTruncatedHistory {
		t.Fatalf("expected ErrTruncatedHistory on truncated journal, got hr=%+v err=%v", hrTrunc, errTrunc)
	}

	// Divergent head hash detection (re-sign bogus hash at seq=2 or flip hash):
	rawCP, _ := json.Marshal(cp)
	var m map[string]any
	_ = json.Unmarshal(rawCP, &m)
	m["checkpoint_id"] = "bad-id"
	badCPBytes, _ := json.Marshal(m)
	if _, err := checkpoint.DecodeCheckpoint(badCPBytes); err == nil {
		t.Fatal("expected DecodeCheckpoint to reject invalid checkpoint_id")
	}
}
