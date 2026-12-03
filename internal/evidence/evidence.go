// Package evidence exports, inspects, and offline-verifies Ed25519ctx-signed
// incident evidence bundles with explicit completeness scope labels and os.Root containment.
package evidence

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/checkpoint"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/incident"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/safefs"
)

const (
	SchemaVersion       = 1
	SignatureCtx        = "kernveil-evidence-v1"
	MaxManifestBytes    = 512 * 1024
	MaxBundleFiles      = 64
	MaxBundleFileBytes  = 16 << 20
	MaxTotalBundleBytes = 64 << 20

	ScopeCompleteJournal       = "COMPLETE_JOURNAL"
	ScopeVerifiedPrefix        = "VERIFIED_PREFIX"
	ScopeSelectedEvents        = "SELECTED_EVENTS"
	ScopePartialReconstruction = "PARTIAL_RECONSTRUCTION"
)

var (
	ErrManifestInvalid = errors.New("evidence: bundle manifest is corrupt or invalid")
	ErrSignature       = errors.New("evidence: bundle signature verification failed")
	ErrIntegrity       = errors.New("evidence: bundle artifact digest or path verification failed")
	ErrSecretLeak      = errors.New("evidence: secret or private key material prohibited in bundle")
)

// BundleFileEntry commits one contained regular file inside an evidence bundle.
type BundleFileEntry struct {
	BundlePath string `json:"bundle_path"`
	Kind       string `json:"kind"`
	SHA256     string `json:"sha256"`
	ByteCount  int64  `json:"byte_count"`
}

// BundleManifest is persisted at <bundle_dir>/manifest.json and signed by a PurposeEvidence key.
type BundleManifest struct {
	SchemaVersion      int                      `json:"schema_version"`
	BundleID           string                   `json:"bundle_id"`
	CreatedAtUTC       string                   `json:"created_at_utc"`
	LedgerID           string                   `json:"ledger_id,omitempty"`
	CompletenessScope  string                   `json:"completeness_scope"`
	CompletenessReason string                   `json:"completeness_reason"`
	RedactedSecrets    bool                     `json:"redacted_secrets"`
	Classification     string                   `json:"classification"`
	Files              []BundleFileEntry        `json:"files"`
	PublicKeyHint      *keyring.PublicKeyRecord `json:"public_key_hint,omitempty"`
	Issuer             string                   `json:"issuer"`
	KeyID              string                   `json:"key_id"`
	Algorithm          string                   `json:"algorithm"`
	SignatureContext   string                   `json:"signature_context"`
	SignatureB64       string                   `json:"signature_b64"`
}

// ExportInput parameterizes creating a signed, redacted offline evidence bundle directory.
type ExportInput struct {
	OutDir           string
	JournalPath      string
	CheckpointPath   string
	SessionDir       string
	ApprovalDir      string
	KeyringStore     *keyring.Store
	SigningIssuer    string
	SigningKeyID     string
	AllowRotatedKeys bool
	Filter           audit.QueryFilter
	Now              time.Time
}

// VerifyResult reports offline verification results against a pinned keyring.Store.
type VerifyResult struct {
	Valid              bool           `json:"valid"`
	Manifest           BundleManifest `json:"manifest"`
	VerifiedFiles      int            `json:"verified_files"`
	TotalBytes         int64          `json:"total_bytes"`
	AuditVerified      bool           `json:"audit_verified"`
	CheckpointVerified bool           `json:"checkpoint_verified"`
	TrustLimitNote     string         `json:"trust_limit_note"`
}

func ValidScope(s string) bool {
	switch s {
	case ScopeCompleteJournal, ScopeVerifiedPrefix, ScopeSelectedEvents, ScopePartialReconstruction:
		return true
	default:
		return false
	}
}

func newBundleID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kvev-" + hex.EncodeToString(b[:]), nil
}

func validBundleID(id string) bool {
	if !strings.HasPrefix(id, "kvev-") || len(id) < 13 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kvev-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func validBundleRelPath(p string) bool {
	if p == "" || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return false
	}
	cleaned := path.Clean(p)
	if cleaned != p || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return false
	}
	if strings.Contains(strings.ToLower(cleaned), ".key.json") {
		return false
	}
	return true
}

func canonicalManifestPayload(m BundleManifest) ([]byte, error) {
	files := make([]map[string]any, 0, len(m.Files))
	for _, f := range m.Files {
		files = append(files, map[string]any{
			"bundle_path": f.BundlePath,
			"kind":        f.Kind,
			"sha256":      f.SHA256,
			"byte_count":  f.ByteCount,
		})
	}
	payload := map[string]any{
		"schema_version":      m.SchemaVersion,
		"bundle_id":           m.BundleID,
		"created_at_utc":      m.CreatedAtUTC,
		"ledger_id":           m.LedgerID,
		"completeness_scope":  m.CompletenessScope,
		"completeness_reason": m.CompletenessReason,
		"redacted_secrets":    m.RedactedSecrets,
		"classification":      m.Classification,
		"files":               files,
		"issuer":              m.Issuer,
		"key_id":              m.KeyID,
		"algorithm":           m.Algorithm,
		"signature_context":   m.SignatureContext,
	}
	return identity.MarshalCanonical(payload)
}

func containsPrivateMaterial(data []byte) bool {
	s := strings.ToLower(string(data))
	return strings.Contains(s, `"seed_b64"`) ||
		strings.Contains(s, "-----begin private") ||
		strings.Contains(s, "-----begin ec private") ||
		strings.Contains(s, "-----begin openssh private")
}

// ExportBundle builds a bounded, redacted, Ed25519ctx-signed offline evidence directory.
func ExportBundle(in ExportInput) (BundleManifest, error) {
	if strings.TrimSpace(in.OutDir) == "" {
		return BundleManifest{}, errors.New("evidence: output directory is required")
	}
	if in.KeyringStore == nil || strings.TrimSpace(in.SigningIssuer) == "" {
		return BundleManifest{}, errors.New("evidence: keyring store and signing_issuer are required")
	}
	nowUTC := in.Now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}

	rep, err := incident.Reconstruct(incident.ReconstructInput{
		JournalPath:      in.JournalPath,
		CheckpointPath:   in.CheckpointPath,
		SessionDir:       in.SessionDir,
		ApprovalDir:      in.ApprovalDir,
		KeyringStore:     in.KeyringStore,
		AllowRotatedKeys: in.AllowRotatedKeys,
		Filter:           in.Filter,
		Now:              nowUTC,
	})
	if err != nil {
		return BundleManifest{}, fmt.Errorf("evidence: reconstruct incident before export: %w", err)
	}

	absOut, err := filepath.Abs(in.OutDir)
	if err != nil {
		return BundleManifest{}, err
	}
	if err := os.MkdirAll(absOut, 0o700); err != nil {
		return BundleManifest{}, fmt.Errorf("evidence: create output dir: %w", err)
	}
	root, err := os.OpenRoot(absOut)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("evidence: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	var files []BundleFileEntry
	writeContained := func(relName, kind string, data []byte) error {
		if !validBundleRelPath(relName) {
			return fmt.Errorf("%w: invalid bundle path %q", ErrIntegrity, relName)
		}
		if int64(len(data)) > MaxBundleFileBytes {
			return fmt.Errorf("%w: %s exceeds %d bytes", ErrIntegrity, relName, MaxBundleFileBytes)
		}
		if containsPrivateMaterial(data) {
			return fmt.Errorf("%w: %s contains private key fields", ErrSecretLeak, relName)
		}
		f, err := root.OpenFile(relName, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		n, werr := f.Write(data)
		serr := f.Sync()
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		if serr != nil {
			return serr
		}
		if cerr != nil {
			return cerr
		}
		sum := sha256.Sum256(data)
		files = append(files, BundleFileEntry{
			BundlePath: relName,
			Kind:       kind,
			SHA256:     hex.EncodeToString(sum[:]),
			ByteCount:  int64(len(data)),
		})
		return nil
	}

	reportBytes, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return BundleManifest{}, err
	}
	if err := writeContained("incident_report.json", "incident_report", append(reportBytes, '\n')); err != nil {
		return BundleManifest{}, err
	}

	var auditLines []byte
	for _, r := range rep.ObservedEvents {
		lb, err := json.Marshal(r)
		if err != nil {
			return BundleManifest{}, err
		}
		auditLines = append(auditLines, lb...)
		auditLines = append(auditLines, '\n')
	}
	if len(auditLines) > 0 {
		if err := writeContained("audit_excerpt.jsonl", "audit_records", auditLines); err != nil {
			return BundleManifest{}, err
		}
	}

	if strings.TrimSpace(in.CheckpointPath) != "" {
		cpBytes, err := safefs.ReadBoundedFile(in.CheckpointPath, checkpoint.MaxCheckpointBytes)
		if err != nil {
			return BundleManifest{}, err
		}
		if err := writeContained("checkpoint.json", "audit_checkpoint", cpBytes); err != nil {
			return BundleManifest{}, err
		}
	}

	// Determine key ID before signing.
	signKeyID := in.SigningKeyID
	var keyRecHint keyring.PublicKeyRecord
	if keys, err := in.KeyringStore.ListKeys(); err == nil {
		for _, k := range keys {
			if k.Issuer == in.SigningIssuer && k.Purpose == keyring.PurposeEvidence && k.Status == keyring.StatusActive {
				if signKeyID == "" || signKeyID == k.KeyID {
					signKeyID = k.KeyID
					keyRecHint = k
					keyRecHint.HasPrivateKey = false
					break
				}
			}
		}
	}
	if keyRecHint.KeyID != "" {
		pubJSON, err := json.MarshalIndent(keyRecHint, "", "  ")
		if err != nil {
			return BundleManifest{}, err
		}
		if err := writeContained("public_key.json", "public_key_hint", append(pubJSON, '\n')); err != nil {
			return BundleManifest{}, err
		}
	}

	scope, reason := classifyCompleteness(in.Filter, rep)
	bundleID, err := newBundleID()
	if err != nil {
		return BundleManifest{}, err
	}
	manifest := BundleManifest{
		SchemaVersion:      SchemaVersion,
		BundleID:           bundleID,
		CreatedAtUTC:       nowUTC.Format(time.RFC3339Nano),
		LedgerID:           rep.LedgerID,
		CompletenessScope:  scope,
		CompletenessReason: reason,
		RedactedSecrets:    true,
		Classification:     rep.Classification,
		Files:              files,
		Issuer:             in.SigningIssuer,
		KeyID:              signKeyID,
		Algorithm:          keyring.AlgorithmEd25519,
		SignatureContext:   SignatureCtx,
	}
	if keyRecHint.KeyID != "" {
		manifest.PublicKeyHint = &keyRecHint
	}

	canon, err := canonicalManifestPayload(manifest)
	if err != nil {
		return BundleManifest{}, err
	}
	sig, signedKey, err := in.KeyringStore.SignWithPurpose(in.SigningIssuer, manifest.KeyID, keyring.PurposeEvidence, SignatureCtx, canon)
	if err != nil {
		return BundleManifest{}, fmt.Errorf("evidence: sign manifest: %w", err)
	}
	manifest.KeyID = signedKey.KeyID
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(sig)

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BundleManifest{}, err
	}
	if err := safefs.WriteAtomicReplace(filepath.Join(absOut, "manifest.json"), append(manifestBytes, '\n'), 0o600, ".ev-tmp-*"); err != nil {
		return BundleManifest{}, err
	}
	return manifest, nil
}

func classifyCompleteness(f audit.QueryFilter, rep incident.Report) (string, string) {
	hasMissingGap := false
	for _, g := range rep.UnknownGaps {
		if strings.Contains(g, "unreadable or missing") || strings.Contains(g, "unavailable") || strings.Contains(g, "OUTCOME_UNKNOWN") {
			hasMissingGap = true
			break
		}
	}
	if hasMissingGap {
		return ScopePartialReconstruction, "One or more correlated records were missing or terminated in OUTCOME_UNKNOWN."
	}
	filtered := f.SessionID != "" || f.RequestID != "" || f.ApprovalID != "" || f.CapabilityID != "" ||
		f.SnapshotID != "" || f.RecoveryPlanID != "" || f.ActionCategory != "" || f.Outcome != "" ||
		f.Decision != "" || f.ServerID != "" || !f.SinceUTC.IsZero() || !f.UntilUTC.IsZero()
	if filtered || len(rep.ObservedEvents) < rep.TotalRecordsInLog {
		return ScopeSelectedEvents, fmt.Sprintf("Filtered excerpt containing %d of %d total journal records.", len(rep.ObservedEvents), rep.TotalRecordsInLog)
	}
	if rep.CheckpointVerified {
		return ScopeCompleteJournal, fmt.Sprintf("Full verified journal (%d records) anchored by verified checkpoint.", rep.TotalRecordsInLog)
	}
	return ScopeVerifiedPrefix, fmt.Sprintf("Full local hash-chain verified journal (%d records); no external checkpoint was included.", rep.TotalRecordsInLog)
}

// DecodeManifest parses and strictly validates a BundleManifest JSON payload in memory.
func DecodeManifest(raw []byte) (BundleManifest, error) {
	var m BundleManifest
	if err := safefs.DecodeStrictJSON(raw, MaxManifestBytes, &m); err != nil {
		return BundleManifest{}, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	if m.SchemaVersion != SchemaVersion || !validBundleID(m.BundleID) || !ValidScope(m.CompletenessScope) {
		return BundleManifest{}, fmt.Errorf("%w: invalid version, bundle_id, or completeness_scope", ErrManifestInvalid)
	}
	if m.Algorithm != keyring.AlgorithmEd25519 || m.SignatureContext != SignatureCtx {
		return BundleManifest{}, fmt.Errorf("%w: invalid signature algorithm or context", ErrManifestInvalid)
	}
	if strings.TrimSpace(m.Issuer) == "" || strings.TrimSpace(m.KeyID) == "" || strings.TrimSpace(m.SignatureB64) == "" {
		return BundleManifest{}, fmt.Errorf("%w: missing issuer, key_id, or signature", ErrManifestInvalid)
	}
	if _, err := time.Parse(time.RFC3339Nano, m.CreatedAtUTC); err != nil {
		return BundleManifest{}, fmt.Errorf("%w: invalid created_at_utc", ErrManifestInvalid)
	}
	if len(m.Files) == 0 || len(m.Files) > MaxBundleFiles {
		return BundleManifest{}, fmt.Errorf("%w: file count %d out of bounds", ErrManifestInvalid, len(m.Files))
	}
	seen := make(map[string]struct{}, len(m.Files))
	var total int64
	for _, f := range m.Files {
		if !validBundleRelPath(f.BundlePath) || len(f.SHA256) != 64 || f.ByteCount < 0 || f.ByteCount > MaxBundleFileBytes {
			return BundleManifest{}, fmt.Errorf("%w: invalid entry %q", ErrManifestInvalid, f.BundlePath)
		}
		if _, dup := seen[f.BundlePath]; dup {
			return BundleManifest{}, fmt.Errorf("%w: duplicate bundle path %q", ErrManifestInvalid, f.BundlePath)
		}
		seen[f.BundlePath] = struct{}{}
		total += f.ByteCount
		if total > MaxTotalBundleBytes {
			return BundleManifest{}, fmt.Errorf("%w: total bundle bytes exceed limit", ErrManifestInvalid)
		}
	}
	return m, nil
}

// InspectBundle decodes and returns the bundle manifest without verifying external keys.
func InspectBundle(bundleDir string) (BundleManifest, error) {
	absDir, err := filepath.Abs(bundleDir)
	if err != nil {
		return BundleManifest{}, err
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return BundleManifest{}, err
	}
	defer func() { _ = root.Close() }()
	raw, err := readBoundedFromRoot(root, "manifest.json", MaxManifestBytes)
	if err != nil {
		return BundleManifest{}, err
	}
	return DecodeManifest(raw)
}

// VerifyBundleOffline validates an evidence bundle against an explicit caller-supplied
// trusted keyring.Store (`PurposeEvidence`), verifying os.Root path containment, exact file
// byte counts, SHA-256 digests, and contained audit/checkpoint integrity.
func VerifyBundleOffline(bundleDir string, kr *keyring.Store, allowRotated bool) (VerifyResult, error) {
	if kr == nil {
		return VerifyResult{}, errors.New("evidence: explicit trusted keyring store is required for offline verification")
	}
	absDir, err := filepath.Abs(bundleDir)
	if err != nil {
		return VerifyResult{}, err
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return VerifyResult{}, err
	}
	defer func() { _ = root.Close() }()

	rawManifest, err := readBoundedFromRoot(root, "manifest.json", MaxManifestBytes)
	if err != nil {
		return VerifyResult{}, err
	}
	m, err := DecodeManifest(rawManifest)
	if err != nil {
		return VerifyResult{}, err
	}
	canon, err := canonicalManifestPayload(m)
	if err != nil {
		return VerifyResult{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(m.SignatureB64)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("%w: invalid signature base64: %v", ErrSignature, err)
	}
	if _, err := kr.VerifyWithPurpose(m.Issuer, m.KeyID, keyring.PurposeEvidence, m.Algorithm, SignatureCtx, canon, sig, allowRotated); err != nil {
		return VerifyResult{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}

	res := VerifyResult{
		Manifest:       m,
		TrustLimitNote: "Offline verification validates bundle signature against explicit trusted keyring, regular-file containment via os.Root, SHA-256 artifact digests, and explicit completeness scope.",
	}
	for _, entry := range m.Files {
		info, err := root.Lstat(entry.BundlePath)
		if err != nil {
			return res, fmt.Errorf("%w: stat %s: %v", ErrIntegrity, entry.BundlePath, err)
		}
		if !info.Mode().IsRegular() {
			return res, fmt.Errorf("%w: %s is not a regular file", ErrIntegrity, entry.BundlePath)
		}
		data, err := readBoundedFromRoot(root, entry.BundlePath, MaxBundleFileBytes)
		if err != nil {
			return res, fmt.Errorf("%w: read %s: %v", ErrIntegrity, entry.BundlePath, err)
		}
		if int64(len(data)) != entry.ByteCount {
			return res, fmt.Errorf("%w: size mismatch on %s (%d != %d)", ErrIntegrity, entry.BundlePath, len(data), entry.ByteCount)
		}
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != entry.SHA256 {
			return res, fmt.Errorf("%w: sha256 mismatch on %s", ErrIntegrity, entry.BundlePath)
		}
		if containsPrivateMaterial(data) {
			return res, fmt.Errorf("%w: unexpected private material in %s", ErrSecretLeak, entry.BundlePath)
		}
		res.VerifiedFiles++
		res.TotalBytes += entry.ByteCount

		if entry.BundlePath == "audit_excerpt.jsonl" && (m.CompletenessScope == ScopeCompleteJournal || m.CompletenessScope == ScopeVerifiedPrefix) {
			vr, err := audit.VerifyFile(filepath.Join(absDir, "audit_excerpt.jsonl"))
			if err != nil || !vr.Valid {
				return res, fmt.Errorf("%w: audit excerpt verification failed: %v %s", ErrIntegrity, err, vr.Error)
			}
			res.AuditVerified = true
		}
		if entry.BundlePath == "checkpoint.json" {
			if _, err := checkpoint.LoadAndVerify(filepath.Join(absDir, "checkpoint.json"), kr, allowRotated); err != nil {
				return res, fmt.Errorf("%w: bundle checkpoint failed: %v", ErrIntegrity, err)
			}
			res.CheckpointVerified = true
		}
	}
	res.Valid = true
	return res, nil
}

func readBoundedFromRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrIntegrity, rel, maxBytes)
	}
	return data, nil
}
