// Package audit implements a durable append-only hash-chained JSONL audit journal.
//
// Security note: A local hash chain provides tamper-evidence against uncoordinated
// mid-log modifications relative to the head hash, NOT tamper-proof resistance against
// an administrator or process capable of truncating the tail or rewriting the file from genesis.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/safefs"
)

const (
	// RecordSchemaVersion is the schema written for new records. Historical v1..v3
	// records remain verifiable: hashing is version-aware.
	RecordSchemaVersion = 4
	SchemaVersionV3     = 3
	SchemaVersionV2     = 2
	LegacySchemaVersion = 1
	DomainSeparator     = "kernveil-audit-v1\x00"
	GenesisPrevHash     = "0000000000000000000000000000000000000000000000000000000000000000"

	OutcomeAuthorizedPreDispatch = "AUTHORIZED_PRE_DISPATCH"
	OutcomeDenied                = "DENIED"
	OutcomeDispatched            = "DISPATCHED"
	OutcomeSucceeded             = "SUCCEEDED"
	OutcomeFailed                = "FAILED"
	OutcomeUnknown               = "UNKNOWN"
	OutcomeMonitorWouldDeny      = "MONITOR_WOULD_DENY"
	OutcomeToolDrift             = "TOOL_SCHEMA_DRIFT"
	OutcomeCatalogObserved       = "CATALOG_OBSERVED"
	OutcomeCatalogIncomplete     = "CATALOG_INCOMPLETE"
	OutcomeTrustEnrolled         = "TRUST_ENROLLED"
	OutcomeTrustRevoked          = "TRUST_REVOKED"
	OutcomeTrustChanged          = "TRUST_CHANGED"
	OutcomeSchemaRejected        = "SCHEMA_REJECTED"
	OutcomeCapabilityRejected    = "CAPABILITY_REJECTED"

	// Mission 02 supply-chain outcomes. Schema v2 hash chaining is unchanged; these
	// values only extend the outcome vocabulary.
	OutcomePackageLookup         = "PACKAGE_LOOKUP"
	OutcomePackageMetadataDenied = "PACKAGE_METADATA_DENIED"
	OutcomeArtifactVerified      = "ARTIFACT_VERIFIED"
	OutcomeArtifactRejected      = "ARTIFACT_REJECTED"
	OutcomeInstallPlanCreated    = "INSTALL_PLAN_CREATED"
	OutcomeInstallPlanRejected   = "INSTALL_PLAN_REJECTED"

	// Mission 03 confined-execution outcomes. The chain format is unchanged; these extend the
	// outcome vocabulary so kernel-boundary evidence is durably recorded before dispatch.
	OutcomeSandboxAuthorized = "SANDBOX_AUTHORIZED"
	OutcomeSandboxDispatched = "SANDBOX_DISPATCHED"
	OutcomeSandboxExited     = "SANDBOX_EXITED"
	OutcomeSandboxFailed     = "SANDBOX_FAILED"
	OutcomeSandboxDenied     = "SANDBOX_DENIED"

	// Mission 04 cryptographic session, capability, approval, and outcome outcomes.
	OutcomeIdentityCreated   = "IDENTITY_CREATED"
	OutcomeIdentityVerified  = "IDENTITY_VERIFIED"
	OutcomeIdentityRejected  = "IDENTITY_REJECTED"
	OutcomeKeyRotated        = "KEY_ROTATED"
	OutcomeKeyRevoked        = "KEY_REVOKED"
	OutcomeApprovalRequested = "APPROVAL_REQUESTED"
	OutcomeApprovalApproved  = "APPROVAL_APPROVED"
	OutcomeApprovalDenied    = "APPROVAL_DENIED"
	OutcomeApprovalRevoked   = "APPROVAL_REVOKED"
	OutcomeCapabilityClaimed = "CAPABILITY_CLAIMED"
	OutcomeOutcomeUnknown    = "OUTCOME_UNKNOWN"

	// Mission 05 tamper-evident checkpoints, snapshots, recovery, and journal rotation outcomes.
	OutcomeCheckpointCreated = "CHECKPOINT_CREATED"
	OutcomeJournalRotated    = "JOURNAL_ROTATED"
	OutcomeSnapshotCaptured  = "SNAPSHOT_CAPTURED"
	OutcomeSnapshotRejected  = "SNAPSHOT_REJECTED"
	OutcomeDiffObserved      = "DIFF_OBSERVED"
	OutcomeRecoveryPlanned   = "RECOVERY_PLANNED"
	OutcomeRecoveryApproved  = "RECOVERY_APPROVED"
	OutcomeRecoveryApplied   = "RECOVERY_APPLIED"
	OutcomeRecoveryPartial   = "RECOVERY_PARTIAL"
	OutcomeRecoveryVerified  = "RECOVERY_VERIFIED"
	OutcomeRecoveryConflict  = "RECOVERY_CONFLICT"
)

// ErrJournalLocked indicates another KERNVEIL writer currently holds the exclusive audit lock.
var ErrJournalLocked = errors.New("audit: journal writer lock already held")

// EventInput represents an unchained audit event submitted for durable recording.
type EventInput struct {
	SessionID      string
	RequestID      string
	ActionCategory string
	ServerID       string
	TargetIdentity string
	PolicyVersion  string
	Decision       string
	ReasonCode     string
	Outcome        string
	Mode           string
	Metadata       map[string]any

	ToolFingerprint   string
	CatalogGeneration uint64
	TrustState        string

	// Mission 04 cryptographic authorization bindings (Schema v3+).
	KeyID        string
	CapabilityID string
	ApprovalID   string
	ActionDigest string

	// Mission 05 forensic ledger, snapshot, and recovery bindings (Schema v4).
	LedgerID       string
	SnapshotID     string
	RecoveryPlanID string
}

// Record is the persisted, hash-chained audit record.
type Record struct {
	SchemaVersion     int               `json:"schema_version"`
	Sequence          uint64            `json:"sequence"`
	EventID           string            `json:"event_id"`
	LedgerID          string            `json:"ledger_id,omitempty"`
	SessionID         string            `json:"session_id"`
	RequestID         string            `json:"request_id,omitempty"`
	TimestampUTC      string            `json:"timestamp_utc"`
	ActionCategory    string            `json:"action_category"`
	ServerID          string            `json:"server_id,omitempty"`
	TargetIdentity    string            `json:"target_identity"`
	PolicyVersion     string            `json:"policy_version,omitempty"`
	Decision          string            `json:"decision"`
	ReasonCode        string            `json:"reason_code"`
	Outcome           string            `json:"outcome"`
	Mode              string            `json:"mode"`
	RedactedSummary   map[string]string `json:"redacted_summary,omitempty"`
	ToolFingerprint   string            `json:"tool_fingerprint,omitempty"`
	CatalogGeneration uint64            `json:"catalog_generation,omitempty"`
	TrustState        string            `json:"trust_state,omitempty"`
	KeyID             string            `json:"key_id,omitempty"`
	CapabilityID      string            `json:"capability_id,omitempty"`
	ApprovalID        string            `json:"approval_id,omitempty"`
	ActionDigest      string            `json:"action_digest,omitempty"`
	SnapshotID        string            `json:"snapshot_id,omitempty"`
	RecoveryPlanID    string            `json:"recovery_plan_id,omitempty"`
	PrevHash          string            `json:"prev_hash"`
	RecordHash        string            `json:"record_hash"`
}

// VerifyResult summarizes independent audit journal verification.
type VerifyResult struct {
	Valid          bool   `json:"valid"`
	RecordCount    int    `json:"record_count"`
	HeadSequence   uint64 `json:"head_sequence"`
	HeadHash       string `json:"head_hash"`
	Error          string `json:"error,omitempty"`
	TrustLimitNote string `json:"trust_limit_note"`
}

// Journal provides serialized, exclusive-locked, fsync-backed append-only audit storage.
type Journal struct {
	mu         sync.Mutex
	path       string
	file       *os.File
	writerLock *safefs.FileLock
	ledgerID   string
	seq        uint64
	headHash   string
	redactKeys map[string]struct{}
	now        func() time.Time
	closed     bool
}

// OpenJournal opens or creates a durable audit journal under an exclusive OS writer lock,
// validating any existing chain fail-closed before appending.
func OpenJournal(path string, redactKeys []string) (*Journal, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("audit journal path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}

	writerLock, err := safefs.TryLockFile(path + ".lock")
	if err != nil {
		if errors.Is(err, safefs.ErrLocked) {
			return nil, fmt.Errorf("%w: %s", ErrJournalLocked, path)
		}
		return nil, fmt.Errorf("acquire audit writer lock: %w", err)
	}
	releaseOnErr := true
	defer func() {
		if releaseOnErr && writerLock != nil {
			_ = writerLock.Close()
		}
	}()

	var seq uint64
	headHash := GenesisPrevHash
	var ledgerID string
	if _, err := os.Stat(path); err == nil {
		vr, err := VerifyFile(path)
		if err != nil {
			return nil, fmt.Errorf("verify existing audit journal: %w", err)
		}
		if !vr.Valid {
			return nil, fmt.Errorf("existing audit journal integrity check failed: %s", vr.Error)
		}
		seq = vr.HeadSequence
		if vr.RecordCount > 0 {
			headHash = vr.HeadHash
		}
		if existingRecs, lerr := ListFile(path, 0); lerr == nil {
			for i := len(existingRecs) - 1; i >= 0; i-- {
				if existingRecs[i].LedgerID != "" {
					ledgerID = existingRecs[i].LedgerID
					break
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat audit journal: %w", err)
	}

	ledgerID, err = loadOrInitLedgerID(path, ledgerID)
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit journal: %w", err)
	}

	rk := defaultRedactMap()
	for _, k := range redactKeys {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm != "" {
			rk[norm] = struct{}{}
		}
	}

	releaseOnErr = false
	return &Journal{
		path:       path,
		file:       f,
		writerLock: writerLock,
		ledgerID:   ledgerID,
		seq:        seq,
		headHash:   headHash,
		redactKeys: rk,
		now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// LedgerID returns the stable cryptographic ledger identity bound to this audit journal.
func (j *Journal) LedgerID() string {
	if j == nil {
		return ""
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.ledgerID
}

// Head returns the current sequence and head hash persisted in this journal.
func (j *Journal) Head() (uint64, string) {
	if j == nil {
		return 0, GenesisPrevHash
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.seq, j.headHash
}

// Path returns the journal file path.
func (j *Journal) Path() string {
	if j == nil {
		return ""
	}
	return j.path
}

// Append writes a redacted, hash-chained record and calls fsync before returning success.
func (j *Journal) Append(ctx context.Context, ev EventInput) (Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return Record{}, ctx.Err()
	}
	if j == nil {
		return Record{}, errors.New("nil audit journal")
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.closed || j.file == nil {
		return Record{}, errors.New("audit journal is closed")
	}

	nextSeq := j.seq + 1
	eventID, err := newEventID()
	if err != nil {
		return Record{}, fmt.Errorf("generate event id: %w", err)
	}
	ledgerID := strings.TrimSpace(ev.LedgerID)
	if ledgerID == "" {
		ledgerID = j.ledgerID
	}

	rec := Record{
		SchemaVersion:     RecordSchemaVersion,
		Sequence:          nextSeq,
		EventID:           eventID,
		LedgerID:          sanitizeText(ledgerID, 64),
		SessionID:         sanitizeText(ev.SessionID, 128),
		RequestID:         sanitizeText(ev.RequestID, 128),
		TimestampUTC:      j.now().UTC().Format(time.RFC3339Nano),
		ActionCategory:    sanitizeText(ev.ActionCategory, 64),
		ServerID:          sanitizeText(ev.ServerID, 128),
		TargetIdentity:    sanitizeText(ev.TargetIdentity, 256),
		PolicyVersion:     sanitizeText(ev.PolicyVersion, 64),
		Decision:          sanitizeText(ev.Decision, 32),
		ReasonCode:        sanitizeText(ev.ReasonCode, 64),
		Outcome:           sanitizeText(ev.Outcome, 64),
		Mode:              sanitizeText(ev.Mode, 32),
		RedactedSummary:   redactMetadata(ev.Metadata, j.redactKeys),
		ToolFingerprint:   sanitizeText(ev.ToolFingerprint, 64),
		CatalogGeneration: ev.CatalogGeneration,
		TrustState:        sanitizeText(ev.TrustState, 32),
		KeyID:             sanitizeText(ev.KeyID, 64),
		CapabilityID:      sanitizeText(ev.CapabilityID, 64),
		ApprovalID:        sanitizeText(ev.ApprovalID, 64),
		ActionDigest:      sanitizeText(ev.ActionDigest, 64),
		SnapshotID:        sanitizeText(ev.SnapshotID, 64),
		RecoveryPlanID:    sanitizeText(ev.RecoveryPlanID, 64),
		PrevHash:          j.headHash,
	}

	hash, err := computeRecordHash(rec)
	if err != nil {
		return Record{}, fmt.Errorf("hash audit record: %w", err)
	}
	rec.RecordHash = hash

	line, err := json.Marshal(rec)
	if err != nil {
		return Record{}, fmt.Errorf("marshal audit record: %w", err)
	}
	line = append(line, '\n')

	n, err := j.file.Write(line)
	if err != nil {
		return Record{}, fmt.Errorf("write audit record: %w", err)
	}
	if n != len(line) {
		return Record{}, fmt.Errorf("short write to audit journal: wrote %d of %d bytes", n, len(line))
	}
	if err := j.file.Sync(); err != nil {
		return Record{}, fmt.Errorf("fsync audit journal: %w", err)
	}

	j.seq = nextSeq
	j.headHash = rec.RecordHash
	return rec, nil
}

// Close flushes, closes the underlying audit file, and releases the writer lock.
func (j *Journal) Close() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	var syncErr, closeErr, lockErr error
	if j.file != nil {
		syncErr = j.file.Sync()
		closeErr = j.file.Close()
		j.file = nil
	}
	if j.writerLock != nil {
		lockErr = j.writerLock.Close()
		j.writerLock = nil
	}
	return errors.Join(syncErr, closeErr, lockErr)
}

// VerifyFile checks canonical hash chain integrity from genesis through EOF.
func VerifyFile(path string) (VerifyResult, error) {
	res := VerifyResult{
		HeadHash:       GenesisPrevHash,
		TrustLimitNote: "Verified internal hash-chain consistency from genesis only. Without an independent external checkpoint, a local administrator or process with write access could truncate trailing records or rewrite the entire file.",
	}
	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)

	expectedSeq := uint64(1)
	expectedPrev := GenesisPrevHash
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		rec, err := DecodeRecord(line)
		if err != nil {
			res.Error = fmt.Sprintf("line %d decode error: %v", expectedSeq, err)
			return res, nil
		}
		if err := ValidateRecord(rec, expectedSeq, expectedPrev); err != nil {
			res.Error = err.Error()
			return res, nil
		}
		res.RecordCount++
		res.HeadSequence = rec.Sequence
		res.HeadHash = rec.RecordHash
		expectedSeq++
		expectedPrev = rec.RecordHash
	}
	if err := scanner.Err(); err != nil {
		return res, err
	}
	res.Valid = true
	return res, nil
}

// ListFile reads up to limit trailing records from an audit journal.
func ListFile(path string, limit int) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var all []Record
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec Record
		decoded, err := DecodeRecord(line)
		if err != nil {
			return nil, fmt.Errorf("parse audit record: %w", err)
		}
		rec = decoded
		all = append(all, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

func computeRecordHash(rec Record) (string, error) {
	payload := map[string]any{
		"schema_version":   rec.SchemaVersion,
		"sequence":         rec.Sequence,
		"event_id":         rec.EventID,
		"session_id":       rec.SessionID,
		"request_id":       rec.RequestID,
		"timestamp_utc":    rec.TimestampUTC,
		"action_category":  rec.ActionCategory,
		"server_id":        rec.ServerID,
		"target_identity":  rec.TargetIdentity,
		"policy_version":   rec.PolicyVersion,
		"decision":         rec.Decision,
		"reason_code":      rec.ReasonCode,
		"outcome":          rec.Outcome,
		"mode":             rec.Mode,
		"redacted_summary": rec.RedactedSummary,
		"prev_hash":        rec.PrevHash,
	}
	// Schema v2 binds Mission 01 tool integrity evidence into the chain. Schema v1
	// records must hash exactly as they did historically, so the new members are only
	// included for v2 and later.
	if rec.SchemaVersion >= 2 {
		payload["tool_fingerprint"] = rec.ToolFingerprint
		payload["catalog_generation"] = rec.CatalogGeneration
		payload["trust_state"] = rec.TrustState
	}
	if rec.SchemaVersion >= 3 {
		payload["key_id"] = rec.KeyID
		payload["capability_id"] = rec.CapabilityID
		payload["approval_id"] = rec.ApprovalID
		payload["action_digest"] = rec.ActionDigest
	}
	if rec.SchemaVersion >= 4 {
		payload["ledger_id"] = rec.LedgerID
		payload["snapshot_id"] = rec.SnapshotID
		payload["recovery_plan_id"] = rec.RecoveryPlanID
	}
	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(DomainSeparator))
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DecodeRecord decodes one audit record line with strict field validation.
// It is a pure in-memory function so decoding can be fuzzed without filesystem cost.
func DecodeRecord(line []byte) (Record, error) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return Record{}, errors.New("empty audit record line")
	}
	var rec Record
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return Record{}, err
	}
	if !ValidSchemaVersion(rec.SchemaVersion) {
		return Record{}, fmt.Errorf("unsupported schema_version %d", rec.SchemaVersion)
	}
	return rec, nil
}

// ValidSchemaVersion reports whether v is a supported persisted audit schema version (1..4).
func ValidSchemaVersion(v int) bool {
	return v == LegacySchemaVersion || v == SchemaVersionV2 || v == SchemaVersionV3 || v == RecordSchemaVersion
}

// ValidateRecord checks the structural and hash invariants of one decoded record
// against its expected sequence and previous hash.
func ValidateRecord(rec Record, expectedSeq uint64, expectedPrev string) error {
	if !ValidSchemaVersion(rec.SchemaVersion) {
		return fmt.Errorf("unsupported schema_version %d", rec.SchemaVersion)
	}
	if rec.Sequence != expectedSeq {
		return fmt.Errorf("sequence mismatch: got %d, want %d", rec.Sequence, expectedSeq)
	}
	if rec.PrevHash != expectedPrev {
		return fmt.Errorf("prev_hash mismatch at sequence %d", rec.Sequence)
	}
	want, err := computeRecordHash(rec)
	if err != nil {
		return fmt.Errorf("canonical hash error at sequence %d: %v", rec.Sequence, err)
	}
	if rec.RecordHash != want {
		return fmt.Errorf("record_hash mismatch at sequence %d", rec.Sequence)
	}
	return nil
}

func defaultRedactMap() map[string]struct{} {
	keys := []string{
		"token", "secret", "password", "passwd", "authorization",
		"cookie", "api_key", "apikey", "private_key", "access_token",
		"refresh_token", "client_secret", "bearer",
		"signature_b64", "seed_b64", "private_seed", "capability_token",
		"approval_secret", "raw_token",
	}
	m := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		m[k] = struct{}{}
	}
	return m
}

func redactMetadata(meta map[string]any, redactKeys map[string]struct{}) map[string]string {
	if len(meta) == 0 {
		return nil
	}
	keys := make([]string, 0, len(meta))
	for k := range meta {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]string, len(keys))
	for _, k := range keys {
		sk := sanitizeText(k, 64)
		if isSensitiveKey(k, redactKeys) {
			out[sk] = "[REDACTED]"
			continue
		}
		out[sk] = redactValue(meta[k], redactKeys, 0)
	}
	return out
}

func redactValue(v any, redactKeys map[string]struct{}, depth int) string {
	if depth > 4 {
		return "[TRUNCATED]"
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			if isSensitiveKey(k, redactKeys) {
				parts = append(parts, sanitizeText(k, 32)+"=[REDACTED]")
			} else {
				parts = append(parts, sanitizeText(k, 32)+"="+redactValue(x[k], redactKeys, depth+1))
			}
		}
		return sanitizeText("{"+strings.Join(parts, ", ")+"}", 128)
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			parts = append(parts, redactValue(item, redactKeys, depth+1))
		}
		return sanitizeText("["+strings.Join(parts, ", ")+"]", 128)
	default:
		vStr := fmt.Sprintf("%v", v)
		if containsSecretPattern(vStr) {
			return "[REDACTED]"
		}
		return sanitizeText(vStr, 128)
	}
}

func isSensitiveKey(key string, redactKeys map[string]struct{}) bool {
	low := strings.ToLower(key)
	for rk := range redactKeys {
		if strings.Contains(low, rk) {
			return true
		}
	}
	return false
}

func containsSecretPattern(v string) bool {
	low := strings.ToLower(v)
	return strings.Contains(low, "bearer ") ||
		strings.Contains(low, "ghp_") ||
		strings.Contains(low, "github_pat_") ||
		strings.Contains(low, "sk-") ||
		strings.Contains(low, "-----begin ")
}

func sanitizeText(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	res := strings.TrimSpace(b.String())
	if maxLen > 0 && len(res) > maxLen {
		return res[:maxLen]
	}
	return res
}

func newEventID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func ledgerIDPath(journalPath string) string {
	return journalPath + ".ledger-id"
}

func loadOrInitLedgerID(journalPath, existingFromLog string) (string, error) {
	p := ledgerIDPath(journalPath)
	if raw, err := safefs.ReadBoundedFile(p, 256); err == nil {
		id := strings.TrimSpace(string(raw))
		if id != "" {
			if existingFromLog != "" && existingFromLog != id {
				return "", fmt.Errorf("audit: ledger_id mismatch between file %q and journal records %q", id, existingFromLog)
			}
			return id, nil
		}
		return "", fmt.Errorf("audit: corrupt empty ledger id file %s", p)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("audit: read ledger id: %w", err)
	}

	id := strings.TrimSpace(existingFromLog)
	if id == "" {
		rawID, err := newEventID()
		if err != nil {
			return "", fmt.Errorf("audit: generate ledger id: %w", err)
		}
		id = "kvl-" + rawID[:24]
	}
	if err := safefs.WriteExclusiveFile(p, []byte(id+"\n"), 0o600, true); err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, rerr := safefs.ReadBoundedFile(p, 256)
			if rerr == nil && strings.TrimSpace(string(raw)) != "" {
				return strings.TrimSpace(string(raw)), nil
			}
		}
		return "", fmt.Errorf("audit: persist ledger id: %w", err)
	}
	return id, nil
}
