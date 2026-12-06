package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestCheckpoint_M081_HistoryDivergenceAndCorruptionErrors(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	kr, err := keyring.Open(filepath.Join(tmp, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	keyRec, err := kr.InitWithPurpose("audit-authority", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatal(err)
	}

	jPath := filepath.Join(tmp, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-1", ActionCategory: "test", TargetIdentity: "t1", Decision: "ALLOW", ReasonCode: "OK", Outcome: "OK",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp, err := Create(jPath, kr, "audit-authority", keyRec.KeyID, "", now)
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()

	// 1. Valid VerifyJournalHistory succeeds.
	if res, err := VerifyJournalHistory(jPath, cp, kr, false); err != nil || !res.Valid {
		t.Fatalf("expected valid VerifyJournalHistory, got res=%+v err=%v", res, err)
	}

	// 2. Bad checkpoint signature -> StatusCheckpointBad.
	badCP := cp
	badCP.SignatureB64 = "AAAA"
	if res, err := VerifyJournalHistory(jPath, badCP, kr, false); err == nil || res.DivergenceStatus != StatusCheckpointBad {
		t.Fatalf("expected StatusCheckpointBad, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 3. Truncated journal -> StatusTruncatedHistory: copy truncated 0-line or empty journal at same ledger via VerifyJournalHistory on seq=2 checkpoint.
	jOpen2, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = jOpen2.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-1b", ActionCategory: "test", TargetIdentity: "t1b", Decision: "ALLOW", ReasonCode: "OK", Outcome: "OK",
	})
	if err != nil {
		t.Fatal(err)
	}
	cp2, err := Create(jPath, kr, "audit-authority", keyRec.KeyID, "", now)
	if err != nil {
		t.Fatal(err)
	}
	_ = jOpen2.Close()

	// Write single first-line truncation into jPath -> headSeq=1 < cp2.Sequence=2 -> ErrTruncatedHistory.
	origRaw, _ := os.ReadFile(jPath)
	firstNL := strings.IndexByte(string(origRaw), '\n')
	_ = os.WriteFile(jPath, origRaw[:firstNL+1], 0o600)
	if res, err := VerifyJournalHistory(jPath, cp2, kr, false); !errors.Is(err, ErrTruncatedHistory) || res.DivergenceStatus != StatusTruncatedHistory {
		t.Fatalf("expected ErrTruncatedHistory, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 4. Ledger ID mismatch -> StatusLedgerMismatch.
	j2Path := filepath.Join(tmp, "other-ledger", "audit.jsonl")
	_ = os.MkdirAll(filepath.Dir(j2Path), 0o700)
	j2, err := audit.OpenJournal(j2Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j2.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-2", ActionCategory: "test", TargetIdentity: "t2", Decision: "ALLOW", ReasonCode: "OK", Outcome: "OK",
	})
	_ = j2.Close()
	if res, err := VerifyJournalHistory(j2Path, cp, kr, false); !errors.Is(err, ErrLedgerMismatch) || res.DivergenceStatus != StatusLedgerMismatch {
		t.Fatalf("expected ErrLedgerMismatch, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 5. Same ledger ID, divergent record hash -> ErrHistoryDiverged.
	// Remove jPath (keeping ledger ID file in tmp) and create a distinct first record under the same ledger ID.
	_ = os.Remove(jPath)
	j3, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = j3.Append(context.Background(), audit.EventInput{
		SessionID: "kvs-div", ActionCategory: "test", TargetIdentity: "divergent", Decision: "DENY", ReasonCode: "NO", Outcome: "DENIED",
	})
	_ = j3.Close()
	if res, err := VerifyJournalHistory(jPath, cp, kr, false); !errors.Is(err, ErrHistoryDiverged) || res.DivergenceStatus != StatusDivergentHistory {
		t.Fatalf("expected ErrHistoryDiverged, got status=%s err=%v", res.DivergenceStatus, err)
	}

	// 6. Empty journal checkpoint (Sequence == 0) verifies cleanly on valid empty journal.
	jEmptyDir := filepath.Join(tmp, "empty-seq0")
	_ = os.MkdirAll(jEmptyDir, 0o700)
	jePath := filepath.Join(jEmptyDir, "audit.jsonl")
	je, err := audit.OpenJournal(jePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = je.Close()
	cp0, err := Create(jePath, kr, "audit-authority", keyRec.KeyID, "", now)
	if err != nil || cp0.Sequence != 0 {
		t.Fatalf("expected seq=0 checkpoint, got cp=%+v err=%v", cp0, err)
	}
	if res0, err := VerifyJournalHistory(jePath, cp0, kr, false); err != nil || !res0.Valid {
		t.Fatalf("expected seq=0 VerifyJournalHistory valid, got res=%+v err=%v", res0, err)
	}

	// 7. Corrupt / missing journal file -> StatusJournalInvalid.
	if res, err := VerifyJournalHistory(filepath.Join(tmp, "missing.jsonl"), cp, kr, false); err == nil || res.DivergenceStatus != StatusJournalInvalid {
		t.Fatalf("expected StatusJournalInvalid on missing file, got status=%s err=%v", res.DivergenceStatus, err)
	}
	badJ := filepath.Join(tmp, "corrupt.jsonl")
	_ = os.WriteFile(badJ, []byte("{bad-json\n"), 0o600)
	if res, err := VerifyJournalHistory(badJ, cp, kr, false); err == nil || res.DivergenceStatus != StatusJournalInvalid {
		t.Fatalf("expected StatusJournalInvalid on corrupt journal, got status=%s err=%v", res.DivergenceStatus, err)
	}
	_ = sha256.New()
	_ = hex.EncodeToString(nil)
	_ = strings.Contains("", "")
}
