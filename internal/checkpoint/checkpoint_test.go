package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/keyring"
)

func setupJournalWithEvents(t *testing.T, count int) (string, *keyring.Store, keyring.PublicKeyRecord, time.Time) {
	t.Helper()
	dir := t.TempDir()
	jPath := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatalf("OpenJournal: %v", err)
	}
	for i := 0; i < count; i++ {
		if _, err := j.Append(context.Background(), audit.EventInput{
			SessionID:      "kvs-1122334455667788",
			ActionCategory: "mcp_tool_call",
			TargetIdentity: "fs/read",
			Decision:       "ALLOW",
			ReasonCode:     "OK",
			Outcome:        audit.OutcomeSucceeded,
			Mode:           "enforce",
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := j.Close(); err != nil {
		t.Fatalf("Close journal: %v", err)
	}

	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open keyring: %v", err)
	}
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	krec, err := kr.InitWithPurpose("audit-authority", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatalf("InitWithPurpose: %v", err)
	}
	return jPath, kr, krec, now
}

func TestCheckpointDetectsTruncationAndRewrittenHistory(t *testing.T) {
	jPath, kr, krec, now := setupJournalWithEvents(t, 4)
	cpPath := filepath.Join(t.TempDir(), "checkpoint.json")

	cp, err := Create(jPath, kr, "audit-authority", krec.KeyID, cpPath, now)
	if err != nil {
		t.Fatalf("Create checkpoint: %v", err)
	}
	loaded, err := LoadAndVerify(cpPath, kr, false)
	if err != nil {
		t.Fatalf("LoadAndVerify: %v", err)
	}

	// Verify full journal + appended tail succeeds.
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatalf("reopen journal: %v", err)
	}
	if _, err := j.Append(context.Background(), audit.EventInput{
		SessionID:      "kvs-1122334455667788",
		ActionCategory: "mcp_tool_call",
		TargetIdentity: "fs/tail",
		Decision:       "ALLOW",
		ReasonCode:     "OK",
		Outcome:        audit.OutcomeSucceeded,
		Mode:           "enforce",
	}); err != nil {
		t.Fatalf("append tail: %v", err)
	}
	_ = j.Close()

	res, err := VerifyJournalHistory(jPath, loaded, kr, false)
	if err != nil || !res.Valid || res.JournalSequence != 5 {
		t.Fatalf("expected valid journal extension verification, got res=%+v err=%v", res, err)
	}

	// Simulate attacker truncating journal back to 2 valid lines (passes standalone VerifyFile!).
	raw, err := os.ReadFile(jPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	truncPath := filepath.Join(t.TempDir(), "truncated.jsonl")
	if err := os.WriteFile(truncPath, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if vr, _ := audit.VerifyFile(truncPath); !vr.Valid {
		t.Fatalf("precondition failed: standalone VerifyFile should treat prefix as internally valid")
	}
	tres, err := VerifyJournalHistory(truncPath, cp, kr, false)
	if !errors.Is(err, ErrTruncatedHistory) || tres.Valid {
		t.Fatalf("expected ErrTruncatedHistory against trusted checkpoint, got res=%+v err=%v", tres, err)
	}

	// Simulate attacker rewriting a brand-new internally-valid journal of >= 4 records with same ledger_id.
	rewrittenDir := t.TempDir()
	rewrittenPath := filepath.Join(rewrittenDir, "audit.jsonl")
	if err := os.WriteFile(rewrittenPath+".ledger-id", []byte(cp.LedgerID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rj, err := audit.OpenJournal(rewrittenPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := rj.Append(context.Background(), audit.EventInput{
			SessionID:      "kvs-9999999999999999",
			ActionCategory: "mcp_tool_call",
			TargetIdentity: "forged",
			Decision:       "ALLOW",
			ReasonCode:     "OK",
			Outcome:        audit.OutcomeSucceeded,
			Mode:           "enforce",
		}); err != nil {
			t.Fatal(err)
		}
	}
	_ = rj.Close()

	dres, err := VerifyJournalHistory(rewrittenPath, cp, kr, false)
	if !errors.Is(err, ErrHistoryDiverged) || dres.Valid {
		t.Fatalf("expected ErrHistoryDiverged for rewritten genesis journal, got res=%+v err=%v", dres, err)
	}
}

func TestCheckpointRejectsWrongKeyPurposeAndSwappedLedger(t *testing.T) {
	jPath, kr, _, now := setupJournalWithEvents(t, 2)

	// Mint a capability key and verify it CANNOT create checkpoints.
	capKey, err := kr.InitWithPurpose("cap-issuer", keyring.PurposeCapability, now)
	if err != nil {
		t.Fatalf("InitWithPurpose cap: %v", err)
	}
	if _, err := Create(jPath, kr, "cap-issuer", capKey.KeyID, "", now); !errors.Is(err, keyring.ErrKeyPurposeMismatch) {
		t.Fatalf("expected ErrKeyPurposeMismatch creating checkpoint with capability key, got %v", err)
	}

	// Also mint checkpoint key for other journal and verify ledger mismatch fails closed.
	chkKey, err := kr.InitWithPurpose("audit-2", keyring.PurposeCheckpoint, now)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := Create(jPath, kr, "audit-2", chkKey.KeyID, "", now)
	if err != nil {
		t.Fatal(err)
	}

	otherPath, _, _, _ := setupJournalWithEvents(t, 3)
	if res, err := VerifyJournalHistory(otherPath, cp, kr, false); !errors.Is(err, ErrLedgerMismatch) || res.Valid {
		t.Fatalf("expected ErrLedgerMismatch on swapped journal, got res=%+v err=%v", res, err)
	}

	// Empty .ledger-id sidecar and spliced mismatched record ledger_id must also trigger ErrLedgerMismatch.
	_ = os.Remove(otherPath + ".ledger-id")
	if res, err := VerifyJournalHistory(otherPath, cp, kr, false); !errors.Is(err, ErrLedgerMismatch) || res.Valid {
		t.Fatalf("expected ErrLedgerMismatch with missing sidecar, got res=%+v err=%v", res, err)
	}

	// Swapped genesis (sequence=0) journal with a different .ledger-id must fail with ErrLedgerMismatch.
	emptyA, err := setupEmptyJournalWithLedger(t, "kvl-alpha-0001")
	if err != nil {
		t.Fatal(err)
	}
	emptyB, err := setupEmptyJournalWithLedger(t, "kvl-bravo-0002")
	if err != nil {
		t.Fatal(err)
	}
	cpGenesis, err := Create(emptyA, kr, "audit-2", chkKey.KeyID, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyJournalHistory(emptyB, cpGenesis, kr, false); !errors.Is(err, ErrLedgerMismatch) || res.Valid {
		t.Fatalf("expected ErrLedgerMismatch on swapped empty genesis ledger, got res=%+v err=%v", res, err)
	}
}

func setupEmptyJournalWithLedger(t *testing.T, ledgerID string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	jPath := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(jPath+".ledger-id", []byte(ledgerID+"\n"), 0o600); err != nil {
		return "", err
	}
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		return "", err
	}
	return jPath, j.Close()
}

func TestCheckpointTamperingDetected(t *testing.T) {
	jPath, kr, krec, now := setupJournalWithEvents(t, 2)
	cp, err := Create(jPath, kr, "audit-authority", krec.KeyID, "", now)
	if err != nil {
		t.Fatal(err)
	}
	cp.Sequence = 1
	cp.RecordCount = 1
	if err := Verify(cp, kr, false); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected ErrSignature on tampered sequence, got %v", err)
	}
}

func FuzzDecodeCheckpoint(f *testing.F) {
	seed, _ := json.Marshal(Checkpoint{
		SchemaVersion:    SchemaVersion,
		CheckpointID:     "kvchk-00112233445566778899aabb",
		LedgerID:         "kvl-00112233",
		Sequence:         1,
		RecordCount:      1,
		HeadHash:         strings.Repeat("a", 64),
		JournalBasename:  "audit.jsonl",
		Issuer:           "audit-authority",
		KeyID:            "kvid-001122334455",
		Algorithm:        keyring.AlgorithmEd25519,
		SignatureContext: SignatureCtx,
		CreatedAtUTC:     "2026-12-01T14:00:00Z",
		SignatureB64:     "AAAA",
	})
	f.Add(seed)
	f.Add([]byte(`{"schema_version":1,"schema_version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeCheckpoint(data)
	})
}
