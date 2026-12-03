// Package checkpoint implements Ed25519ctx-signed audit journal checkpoints and
// independent history continuity verification detecting truncation, log replacement,
// and genesis rewrites relative to an externally retained trusted checkpoint.
package checkpoint

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/safefs"
)

const (
	SchemaVersion      = 1
	SignatureCtx       = "kernveil-checkpoint-v1"
	MaxCheckpointBytes = 64 * 1024

	StatusVerified         = "VERIFIED"
	StatusTruncatedHistory = "TRUNCATED_HISTORY"
	StatusDivergentHistory = "DIVERGENT_HISTORY"
	StatusLedgerMismatch   = "LEDGER_MISMATCH"
	StatusJournalInvalid   = "JOURNAL_INVALID"
	StatusCheckpointBad    = "CHECKPOINT_INVALID"
)

var (
	ErrInvalid          = errors.New("checkpoint: invalid or corrupt checkpoint")
	ErrSignature        = errors.New("checkpoint: signature verification failed")
	ErrTruncatedHistory = errors.New("checkpoint: journal history truncated before trusted checkpoint sequence")
	ErrHistoryDiverged  = errors.New("checkpoint: journal record hash diverges from trusted checkpoint")
	ErrLedgerMismatch   = errors.New("checkpoint: journal ledger_id does not match checkpoint ledger_id")
)

// Checkpoint captures an Ed25519ctx-signed cryptographic commitment to an audit journal head.
type Checkpoint struct {
	SchemaVersion    int    `json:"schema_version"`
	CheckpointID     string `json:"checkpoint_id"`
	LedgerID         string `json:"ledger_id"`
	Sequence         uint64 `json:"sequence"`
	RecordCount      int    `json:"record_count"`
	HeadHash         string `json:"head_hash"`
	JournalBasename  string `json:"journal_basename"`
	Issuer           string `json:"issuer"`
	KeyID            string `json:"key_id"`
	Algorithm        string `json:"algorithm"`
	SignatureContext string `json:"signature_context"`
	CreatedAtUTC     string `json:"created_at_utc"`
	SignatureB64     string `json:"signature_b64"`
}

// HistoryVerifyResult reports verification of a local journal against a trusted checkpoint.
type HistoryVerifyResult struct {
	Valid              bool   `json:"valid"`
	DivergenceStatus   string `json:"divergence_status"`
	CheckpointID       string `json:"checkpoint_id"`
	LedgerID           string `json:"ledger_id"`
	JournalPath        string `json:"journal_path"`
	CheckpointSequence uint64 `json:"checkpoint_sequence"`
	JournalSequence    uint64 `json:"journal_sequence"`
	JournalRecordCount int    `json:"journal_record_count"`
	HeadHash           string `json:"head_hash"`
	Error              string `json:"error,omitempty"`
	TrustLimitNote     string `json:"trust_limit_note"`
}

const defaultTrustNote = "Checkpoint proves history continuity through checkpoint_sequence only when retained outside attacker write scope. Events appended after checkpoint_sequence still rely on the local hash chain until the next independent checkpoint."

func newCheckpointID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kvchk-" + hex.EncodeToString(b[:]), nil
}

func validCheckpointID(id string) bool {
	if !strings.HasPrefix(id, "kvchk-") || len(id) < 14 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kvchk-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func canonicalPayload(cp Checkpoint) ([]byte, error) {
	m := map[string]any{
		"schema_version":    cp.SchemaVersion,
		"checkpoint_id":     cp.CheckpointID,
		"ledger_id":         cp.LedgerID,
		"sequence":          cp.Sequence,
		"record_count":      cp.RecordCount,
		"head_hash":         cp.HeadHash,
		"journal_basename":  cp.JournalBasename,
		"issuer":            cp.Issuer,
		"key_id":            cp.KeyID,
		"algorithm":         cp.Algorithm,
		"signature_context": cp.SignatureContext,
		"created_at_utc":    cp.CreatedAtUTC,
	}
	return identity.MarshalCanonical(m)
}

// Create verifies journalPath from genesis, reads its ledger identity, signs a
// purpose-bound Ed25519ctx checkpoint (`keyring.PurposeCheckpoint`), and atomically
// writes outPath when non-empty.
func Create(journalPath string, kr *keyring.Store, issuer, keyID, outPath string, now time.Time) (Checkpoint, error) {
	if strings.TrimSpace(journalPath) == "" {
		return Checkpoint{}, errors.New("checkpoint: journal path is required")
	}
	if kr == nil {
		return Checkpoint{}, errors.New("checkpoint: keyring store is required")
	}
	vr, err := audit.VerifyFile(journalPath)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: verify journal: %w", err)
	}
	if !vr.Valid {
		return Checkpoint{}, fmt.Errorf("checkpoint: journal integrity check failed: %s", vr.Error)
	}
	recs, err := audit.ListFile(journalPath, 0)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: read journal records: %w", err)
	}

	ledgerID := resolveJournalLedgerID(journalPath, recs)
	if ledgerID == "" {
		return Checkpoint{}, errors.New("checkpoint: unable to determine ledger_id for journal")
	}
	cpID, err := newCheckpointID()
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: generate id: %w", err)
	}

	cp := Checkpoint{
		SchemaVersion:    SchemaVersion,
		CheckpointID:     cpID,
		LedgerID:         ledgerID,
		Sequence:         vr.HeadSequence,
		RecordCount:      vr.RecordCount,
		HeadHash:         vr.HeadHash,
		JournalBasename:  filepath.Base(journalPath),
		Issuer:           issuer,
		KeyID:            keyID,
		Algorithm:        keyring.AlgorithmEd25519,
		SignatureContext: SignatureCtx,
		CreatedAtUTC:     now.UTC().Format(time.RFC3339Nano),
	}
	// Resolve KeyID explicitly before canonical signing when caller omits keyID.
	if cp.KeyID == "" {
		keys, lerr := kr.ListKeys()
		if lerr != nil {
			return Checkpoint{}, lerr
		}
		for _, k := range keys {
			if k.Issuer == issuer && k.Status == keyring.StatusActive && k.Purpose == keyring.PurposeCheckpoint {
				cp.KeyID = k.KeyID
				break
			}
		}
	}

	canon, err := canonicalPayload(cp)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: canonicalize payload: %w", err)
	}
	sig, keyRec, err := kr.SignWithPurpose(issuer, cp.KeyID, keyring.PurposeCheckpoint, SignatureCtx, canon)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: sign payload: %w", err)
	}
	cp.KeyID = keyRec.KeyID
	cp.SignatureB64 = base64.StdEncoding.EncodeToString(sig)

	if strings.TrimSpace(outPath) != "" {
		raw, err := json.MarshalIndent(cp, "", "  ")
		if err != nil {
			return Checkpoint{}, fmt.Errorf("checkpoint: marshal json: %w", err)
		}
		if err := safefs.WriteAtomicReplace(outPath, append(raw, '\n'), 0o600, ".chk-tmp-*"); err != nil {
			return Checkpoint{}, fmt.Errorf("checkpoint: write %s: %w", outPath, err)
		}
	}
	return cp, nil
}

// DecodeCheckpoint strictly decodes and validates a Checkpoint JSON document in memory.
func DecodeCheckpoint(raw []byte) (Checkpoint, error) {
	var cp Checkpoint
	if err := safefs.DecodeStrictJSON(raw, MaxCheckpointBytes, &cp); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := validateStructure(cp); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

func validateStructure(cp Checkpoint) error {
	if cp.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrInvalid, cp.SchemaVersion)
	}
	if !validCheckpointID(cp.CheckpointID) {
		return fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalid, cp.CheckpointID)
	}
	if strings.TrimSpace(cp.LedgerID) == "" || strings.TrimSpace(cp.Issuer) == "" || strings.TrimSpace(cp.KeyID) == "" {
		return fmt.Errorf("%w: missing ledger_id, issuer, or key_id", ErrInvalid)
	}
	if cp.Algorithm != keyring.AlgorithmEd25519 || cp.SignatureContext != SignatureCtx {
		return fmt.Errorf("%w: invalid algorithm or context", ErrInvalid)
	}
	if !isHexSHA256(cp.HeadHash) {
		return fmt.Errorf("%w: invalid head_hash", ErrInvalid)
	}
	if cp.Sequence == 0 && cp.HeadHash != audit.GenesisPrevHash {
		return fmt.Errorf("%w: sequence 0 must reference genesis hash", ErrInvalid)
	}
	if cp.RecordCount < 0 || uint64(cp.RecordCount) != cp.Sequence {
		return fmt.Errorf("%w: record_count (%d) must equal sequence (%d)", ErrInvalid, cp.RecordCount, cp.Sequence)
	}
	if _, err := time.Parse(time.RFC3339Nano, cp.CreatedAtUTC); err != nil {
		return fmt.Errorf("%w: invalid created_at_utc", ErrInvalid)
	}
	if strings.TrimSpace(cp.SignatureB64) == "" {
		return fmt.Errorf("%w: missing signature", ErrInvalid)
	}
	return nil
}

// Verify checks checkpoint structure and its purpose-bound Ed25519ctx signature.
func Verify(cp Checkpoint, kr *keyring.Store, allowRotated bool) error {
	if kr == nil {
		return errors.New("checkpoint: trusted keyring store is required")
	}
	if err := validateStructure(cp); err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(cp.SignatureB64)
	if err != nil {
		return fmt.Errorf("%w: invalid base64 signature: %v", ErrSignature, err)
	}
	canon, err := canonicalPayload(cp)
	if err != nil {
		return err
	}
	if _, err := kr.VerifyWithPurpose(cp.Issuer, cp.KeyID, keyring.PurposeCheckpoint, cp.Algorithm, SignatureCtx, canon, sig, allowRotated); err != nil {
		return fmt.Errorf("%w: %w", ErrSignature, err)
	}
	return nil
}

// LoadAndVerify reads a checkpoint file, validates JSON strictly, and verifies its signature.
func LoadAndVerify(path string, kr *keyring.Store, allowRotated bool) (Checkpoint, error) {
	raw, err := safefs.ReadBoundedFile(path, MaxCheckpointBytes)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: read %s: %w", path, err)
	}
	cp, err := DecodeCheckpoint(raw)
	if err != nil {
		return Checkpoint{}, err
	}
	if err := Verify(cp, kr, allowRotated); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

// VerifyJournalHistory verifies both the trusted checkpoint and journalPath, proving
// that the journal preserves the exact ledger_id and hash at cp.Sequence without
// truncation or genesis rewrite up to cp.Sequence.
func VerifyJournalHistory(journalPath string, cp Checkpoint, kr *keyring.Store, allowRotated bool) (HistoryVerifyResult, error) {
	res := HistoryVerifyResult{
		CheckpointID:       cp.CheckpointID,
		LedgerID:           cp.LedgerID,
		JournalPath:        journalPath,
		CheckpointSequence: cp.Sequence,
		TrustLimitNote:     defaultTrustNote,
	}
	if err := Verify(cp, kr, allowRotated); err != nil {
		res.DivergenceStatus = StatusCheckpointBad
		res.Error = err.Error()
		return res, err
	}

	vr, err := audit.VerifyFile(journalPath)
	if err != nil {
		res.DivergenceStatus = StatusJournalInvalid
		res.Error = err.Error()
		return res, err
	}
	if !vr.Valid {
		res.DivergenceStatus = StatusJournalInvalid
		res.Error = vr.Error
		return res, fmt.Errorf("checkpoint: audit chain invalid: %s", vr.Error)
	}
	res.JournalSequence = vr.HeadSequence
	res.JournalRecordCount = vr.RecordCount
	res.HeadHash = vr.HeadHash

	recs, err := audit.ListFile(journalPath, 0)
	if err != nil {
		res.DivergenceStatus = StatusJournalInvalid
		res.Error = err.Error()
		return res, err
	}
	journalLedger := resolveJournalLedgerID(journalPath, recs)
	if journalLedger != "" && journalLedger != cp.LedgerID {
		res.DivergenceStatus = StatusLedgerMismatch
		res.Error = fmt.Sprintf("journal ledger_id %q != checkpoint ledger_id %q", journalLedger, cp.LedgerID)
		return res, fmt.Errorf("%w: %s", ErrLedgerMismatch, res.Error)
	}
	for _, r := range recs {
		if r.LedgerID != "" && r.LedgerID != cp.LedgerID {
			res.DivergenceStatus = StatusLedgerMismatch
			res.Error = fmt.Sprintf("record seq=%d ledger_id %q != checkpoint %q", r.Sequence, r.LedgerID, cp.LedgerID)
			return res, fmt.Errorf("%w: %s", ErrLedgerMismatch, res.Error)
		}
	}

	if cp.Sequence == 0 {
		res.Valid = true
		res.DivergenceStatus = StatusVerified
		return res, nil
	}
	if vr.HeadSequence < cp.Sequence {
		res.DivergenceStatus = StatusTruncatedHistory
		res.Error = fmt.Sprintf("journal head sequence %d < checkpoint sequence %d", vr.HeadSequence, cp.Sequence)
		return res, fmt.Errorf("%w: %s", ErrTruncatedHistory, res.Error)
	}

	if cp.Sequence == 0 || cp.Sequence > uint64(len(recs)) {
		res.DivergenceStatus = StatusTruncatedHistory
		res.Error = fmt.Sprintf("missing record at checkpoint sequence %d", cp.Sequence)
		return res, fmt.Errorf("%w: %s", ErrTruncatedHistory, res.Error)
	}
	targetIdx := int(cp.Sequence - 1) // #nosec G115 -- bounded above by uint64(len(recs))
	if targetIdx < 0 || targetIdx >= len(recs) || recs[targetIdx].Sequence != cp.Sequence {
		res.DivergenceStatus = StatusTruncatedHistory
		res.Error = fmt.Sprintf("missing record at checkpoint sequence %d", cp.Sequence)
		return res, fmt.Errorf("%w: %s", ErrTruncatedHistory, res.Error)
	}
	if recs[targetIdx].RecordHash != cp.HeadHash {
		res.DivergenceStatus = StatusDivergentHistory
		res.Error = fmt.Sprintf("sequence %d record_hash %s != checkpoint head_hash %s", cp.Sequence, recs[targetIdx].RecordHash, cp.HeadHash)
		return res, fmt.Errorf("%w: %s", ErrHistoryDiverged, res.Error)
	}

	res.Valid = true
	res.DivergenceStatus = StatusVerified
	return res, nil
}

func resolveJournalLedgerID(journalPath string, recs []audit.Record) string {
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].LedgerID != "" {
			return recs[i].LedgerID
		}
	}
	if raw, err := os.ReadFile(journalPath + ".ledger-id"); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}
