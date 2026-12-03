package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/safefs"
)

// SegmentSummary records an archived rotated audit segment and its terminal hash chain state.
type SegmentSummary struct {
	Path          string `json:"path"`
	LedgerID      string `json:"ledger_id"`
	RecordCount   int    `json:"record_count"`
	HeadSequence  uint64 `json:"head_sequence"`
	HeadHash      string `json:"head_hash"`
	FileSHA256    string `json:"file_sha256"`
	RotatedAtUTC  string `json:"rotated_at_utc"`
	ContinuedPath string `json:"continued_path"`
}

// QueryFilter bounds forensic search across audit records.
type QueryFilter struct {
	SessionID      string
	RequestID      string
	ApprovalID     string
	CapabilityID   string
	SnapshotID     string
	RecoveryPlanID string
	ActionCategory string
	Outcome        string
	Decision       string
	ServerID       string
	SinceUTC       time.Time
	UntilUTC       time.Time
	Limit          int
}

// DefaultSearchLimit caps unbounded result return during incident reconstruction/inspection.
const DefaultSearchLimit = 500

// Rotate flushes and archives the current audit file to a timestamped sibling segment
// without deleting existing forensic evidence, opens a fresh segment, and writes a linked
// JOURNAL_ROTATED continuation record referencing the archived segment's SHA-256 and head hash.
func (j *Journal) Rotate(ctx context.Context, reason string) (SegmentSummary, Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return SegmentSummary{}, Record{}, ctx.Err()
	}
	if j == nil {
		return SegmentSummary{}, Record{}, errors.New("nil audit journal")
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.closed || j.file == nil {
		return SegmentSummary{}, Record{}, errors.New("audit journal is closed")
	}
	if err := j.file.Sync(); err != nil {
		return SegmentSummary{}, Record{}, fmt.Errorf("sync active segment before rotation: %w", err)
	}

	vr, err := VerifyFile(j.path)
	if err != nil {
		return SegmentSummary{}, Record{}, fmt.Errorf("verify active segment before rotation: %w", err)
	}
	if !vr.Valid {
		return SegmentSummary{}, Record{}, fmt.Errorf("refusing to rotate corrupt audit journal: %s", vr.Error)
	}
	if vr.RecordCount == 0 {
		return SegmentSummary{}, Record{}, errors.New("audit: cannot rotate empty journal segment")
	}

	segDigest, err := fileSHA256(j.path)
	if err != nil {
		return SegmentSummary{}, Record{}, fmt.Errorf("digest active segment: %w", err)
	}

	nowTS := j.now().UTC()
	dir := filepath.Dir(j.path)
	base := strings.TrimSuffix(filepath.Base(j.path), filepath.Ext(j.path))
	archiveName := fmt.Sprintf("%s.seg-%s-seq%d.jsonl", base, nowTS.Format("20060102T150405.000000000Z"), vr.HeadSequence)
	archivePath := filepath.Join(dir, archiveName)
	if _, err := os.Stat(archivePath); err == nil {
		return SegmentSummary{}, Record{}, fmt.Errorf("audit: rotation target already exists: %s", archivePath)
	}

	if err := j.file.Close(); err != nil {
		return SegmentSummary{}, Record{}, fmt.Errorf("close active segment before rename: %w", err)
	}
	j.file = nil

	if err := os.Rename(j.path, archivePath); err != nil {
		// Re-open original path best effort if rename failed so caller fails closed without silent drop.
		if rf, rerr := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); rerr == nil {
			j.file = rf
		}
		return SegmentSummary{}, Record{}, fmt.Errorf("archive rotated audit segment: %w", err)
	}
	_ = safefs.SyncParentDir(dir)

	nf, err := os.OpenFile(j.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return SegmentSummary{}, Record{}, fmt.Errorf("create successor audit segment: %w", err)
	}
	_ = safefs.SyncParentDir(dir)

	j.file = nf
	j.seq = 0
	j.headHash = GenesisPrevHash

	contRec, err := j.appendUnlocked(ctx, EventInput{
		LedgerID:       j.ledgerID,
		SessionID:      "system",
		ActionCategory: "audit_maintenance",
		TargetIdentity: filepath.Base(archivePath),
		Decision:       "ALLOW",
		ReasonCode:     "AUDIT_SEGMENT_ROTATED",
		Outcome:        OutcomeJournalRotated,
		Mode:           "enforce",
		Metadata: map[string]any{
			"prev_segment_file":   filepath.Base(archivePath),
			"prev_segment_sha256": segDigest,
			"prev_head_sequence":  vr.HeadSequence,
			"prev_head_hash":      vr.HeadHash,
			"reason":              sanitizeText(reason, 128),
		},
	})
	if err != nil {
		return SegmentSummary{}, Record{}, err
	}

	return SegmentSummary{
		Path:          archivePath,
		LedgerID:      j.ledgerID,
		RecordCount:   vr.RecordCount,
		HeadSequence:  vr.HeadSequence,
		HeadHash:      vr.HeadHash,
		FileSHA256:    segDigest,
		RotatedAtUTC:  nowTS.Format(time.RFC3339Nano),
		ContinuedPath: j.path,
	}, contRec, nil
}

// appendUnlocked writes a record when j.mu is already held.
func (j *Journal) appendUnlocked(ctx context.Context, ev EventInput) (Record, error) {
	if ctx != nil && ctx.Err() != nil {
		return Record{}, ctx.Err()
	}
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

// ListSegments discovers all archived segments matching journalPath plus journalPath itself,
// ordered oldest-to-newest.
func ListSegments(journalPath string) ([]string, error) {
	dir := filepath.Dir(journalPath)
	base := strings.TrimSuffix(filepath.Base(journalPath), filepath.Ext(journalPath))
	prefix := base + ".seg-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var archived []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".jsonl") {
			archived = append(archived, filepath.Join(dir, name))
		}
	}
	sort.Strings(archived)
	if _, err := os.Stat(journalPath); err == nil {
		archived = append(archived, journalPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return archived, nil
}

// VerifySegmentContinuity verifies every archived segment + active journal and checks
// that each successor segment links to the immediately prior segment's SHA-256 and head hash.
func VerifySegmentContinuity(journalPath string) (int, []VerifyResult, error) {
	segments, err := ListSegments(journalPath)
	if err != nil {
		return 0, nil, err
	}
	if len(segments) == 0 {
		return 0, nil, os.ErrNotExist
	}
	results := make([]VerifyResult, 0, len(segments))
	total := 0
	var prevHash, prevDigest string
	var prevSeq uint64
	for i, seg := range segments {
		vr, err := VerifyFile(seg)
		if err != nil {
			return total, results, err
		}
		results = append(results, vr)
		if !vr.Valid {
			return total, results, fmt.Errorf("segment %s invalid: %s", filepath.Base(seg), vr.Error)
		}
		if i > 0 {
			recs, err := ListFile(seg, 0)
			if err != nil {
				return total, results, err
			}
			if len(recs) == 0 || recs[0].Outcome != OutcomeJournalRotated {
				return total, results, fmt.Errorf("segment %s missing genesis continuation record", filepath.Base(seg))
			}
			sum := recs[0].RedactedSummary
			if sum["prev_head_hash"] != prevHash || sum["prev_segment_sha256"] != prevDigest || sum["prev_head_sequence"] != fmt.Sprintf("%d", prevSeq) {
				return total, results, fmt.Errorf("segment %s continuation link mismatch", filepath.Base(seg))
			}
		}
		total += vr.RecordCount
		prevHash = vr.HeadHash
		prevSeq = vr.HeadSequence
		prevDigest, err = fileSHA256(seg)
		if err != nil {
			return total, results, err
		}
	}
	return total, results, nil
}

// SearchFile scans journalPath (after structural verification) and returns matching records up to filter.Limit.
func SearchFile(journalPath string, filter QueryFilter) ([]Record, error) {
	vr, err := VerifyFile(journalPath)
	if err != nil {
		return nil, err
	}
	if !vr.Valid {
		return nil, fmt.Errorf("audit search failed verification: %s", vr.Error)
	}
	recs, err := ListFile(journalPath, 0)
	if err != nil {
		return nil, err
	}
	return SearchRecords(recs, filter), nil
}

// SearchRecords filters in-memory verified records cleanly and deterministically with a strict cap.
func SearchRecords(records []Record, filter QueryFilter) []Record {
	limit := filter.Limit
	if limit <= 0 || limit > 5000 {
		limit = DefaultSearchLimit
	}
	out := make([]Record, 0, minInt(len(records), limit))
	for _, r := range records {
		if filter.SessionID != "" && r.SessionID != filter.SessionID {
			continue
		}
		if filter.RequestID != "" && r.RequestID != filter.RequestID {
			continue
		}
		if filter.ApprovalID != "" && r.ApprovalID != filter.ApprovalID {
			continue
		}
		if filter.CapabilityID != "" && r.CapabilityID != filter.CapabilityID {
			continue
		}
		if filter.SnapshotID != "" && r.SnapshotID != filter.SnapshotID {
			continue
		}
		if filter.RecoveryPlanID != "" && r.RecoveryPlanID != filter.RecoveryPlanID {
			continue
		}
		if filter.ActionCategory != "" && r.ActionCategory != filter.ActionCategory {
			continue
		}
		if filter.Outcome != "" && r.Outcome != filter.Outcome {
			continue
		}
		if filter.Decision != "" && r.Decision != filter.Decision {
			continue
		}
		if filter.ServerID != "" && r.ServerID != filter.ServerID {
			continue
		}
		if !filter.SinceUTC.IsZero() || !filter.UntilUTC.IsZero() {
			ts, err := time.Parse(time.RFC3339Nano, r.TimestampUTC)
			if err != nil {
				continue
			}
			if !filter.SinceUTC.IsZero() && ts.Before(filter.SinceUTC) {
				continue
			}
			if !filter.UntilUTC.IsZero() && ts.After(filter.UntilUTC) {
				continue
			}
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
