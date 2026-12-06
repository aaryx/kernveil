package provenance

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aaryx/kernveil/internal/safefs"
	"github.com/sigstore/sigstore-go/pkg/root"
)

const (
	TrustRootSchemaVersion = 1
	MaxTrustRootFileBytes  = 4 << 20 // 4 MiB
	TrustRootUpdateContext = "kernveil-trustroot-update-v1"

	RootStatusActive  = "ACTIVE"
	RootStatusRotated = "ROTATED"
	RootStatusRetired = "RETIRED"
	RootStatusRevoked = "REVOKED"
)

var (
	ErrTrustRootUnavailable  = errors.New("provenance: trusted root store unavailable")
	ErrTrustRootCorrupt      = errors.New("provenance: trusted root metadata corrupt")
	ErrTrustRootStale        = errors.New("provenance: trusted root metadata expired or stale")
	ErrTrustRootRevoked      = errors.New("provenance: trusted root is revoked or retired")
	ErrTrustRootRollback     = errors.New("provenance: trusted root version rollback rejected")
	ErrTrustRootUnauthorized = errors.New("provenance: trusted root update signature required or invalid")
)

// TrustRootRecord binds one explicit Sigstore TrustedRoot JSON snapshot to version,
// digest, lifecycle state, and expiration metadata persisted in the local trust store.
type TrustRootRecord struct {
	RootID         string `json:"root_id"`
	Version        uint64 `json:"version"`
	TUFVersion     int    `json:"tuf_version,omitempty"`
	Status         string `json:"status"`
	SHA256         string `json:"sha256"`
	UpdatedAtUTC   string `json:"updated_at_utc"`
	ExpiresAtUTC   string `json:"expires_at_utc"`
	Note           string `json:"note,omitempty"`
	UpdateSigHex   string `json:"update_sig_hex,omitempty"`
	TrustedRootB64 string `json:"trusted_root_b64"`
}

// TrustRootDocument is the canonical on-disk trust root manifest.
type TrustRootDocument struct {
	SchemaVersion    int               `json:"schema_version"`
	ProfileID        string            `json:"profile_id"`
	UpdaterPubKeyHex string            `json:"updater_pubkey_hex,omitempty"`
	ActiveRootID     string            `json:"active_root_id"`
	ActiveVersion    uint64            `json:"active_version"`
	UpdatedAtUTC     string            `json:"updated_at_utc"`
	Records          []TrustRootRecord `json:"records"`
}

// TrustRootStore manages offline, versioned, atomic persistence and lifecycle enforcement
// for Sigstore TrustedRoot verification material.
type TrustRootStore struct {
	mu         sync.RWMutex
	dir        string
	manifest   string
	lockPath   string
	doc        TrustRootDocument
	parsedByID map[string]*root.TrustedRoot
}

// OpenTrustRootStore opens or initializes a clean directory-scoped TrustRootStore.
// Fails closed if any file is symlinked, oversized, corrupt, or uses an unsupported schema version.
func OpenTrustRootStore(dir string) (*TrustRootStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: empty store directory", ErrTrustRootUnavailable)
	}
	clean := filepath.Clean(dir)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: store path %q must be a real directory", ErrTrustRootCorrupt, clean)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else {
		if err := os.MkdirAll(clean, 0o700); err != nil {
			return nil, err
		}
	}

	s := &TrustRootStore{
		dir:        clean,
		manifest:   filepath.Join(clean, "trustroots.json"),
		lockPath:   filepath.Join(clean, "trustroots.lock"),
		parsedByID: make(map[string]*root.TrustedRoot),
	}
	if err := s.reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Dir returns the store root directory.
func (s *TrustRootStore) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

// InitRoot initializes an empty TrustRootStore with an initial active Sigstore TrustedRoot JSON.
func (s *TrustRootStore) InitRoot(profileID, rootID string, rawTrustedRoot []byte, expiresAt, now time.Time, note string) (TrustRootRecord, error) {
	return s.InitRootWithUpdater(profileID, rootID, rawTrustedRoot, expiresAt, now, note, "")
}

// InitRootWithUpdater initializes an empty TrustRootStore and optionally pins an Ed25519 public key
// (hex-encoded, 32 bytes) required to sign all subsequent UpdateRoot transitions via Ed25519ctx.
func (s *TrustRootStore) InitRootWithUpdater(profileID, rootID string, rawTrustedRoot []byte, expiresAt, now time.Time, note, updaterPubKeyHex string) (TrustRootRecord, error) {
	if s == nil {
		return TrustRootRecord{}, ErrTrustRootUnavailable
	}
	if strings.TrimSpace(profileID) == "" || strings.TrimSpace(rootID) == "" {
		return TrustRootRecord{}, fmt.Errorf("%w: profile_id and root_id are required", ErrTrustRootCorrupt)
	}
	normUpdater := strings.ToLower(strings.TrimSpace(updaterPubKeyHex))
	if normUpdater != "" {
		pubBytes, perr := hex.DecodeString(normUpdater)
		if perr != nil || len(pubBytes) != ed25519.PublicKeySize {
			return TrustRootRecord{}, fmt.Errorf("%w: updater public key must be 32-byte hex", ErrTrustRootCorrupt)
		}
	}
	if len(rawTrustedRoot) == 0 || len(rawTrustedRoot) > MaxTrustRootFileBytes {
		return TrustRootRecord{}, fmt.Errorf("%w: trusted_root payload out of bounds", ErrTrustRootCorrupt)
	}
	parsed, err := root.NewTrustedRootFromJSON(rawTrustedRoot)
	if err != nil {
		return TrustRootRecord{}, fmt.Errorf("%w: parse sigstore trusted_root: %v", ErrTrustRootCorrupt, err)
	}
	if !expiresAt.UTC().After(now.UTC()) {
		return TrustRootRecord{}, fmt.Errorf("%w: initial root expires_at_utc must be in the future", ErrTrustRootStale)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := safefs.LockFile(s.lockPath, 3*time.Second)
	if err != nil {
		return TrustRootRecord{}, err
	}
	defer func() { _ = lock.Close() }()

	if err := s.reload(); err != nil {
		return TrustRootRecord{}, err
	}
	if s.doc.ActiveVersion > 0 {
		return TrustRootRecord{}, fmt.Errorf("%w: trust root already initialized at version %d; use UpdateRoot", ErrTrustRootRollback, s.doc.ActiveVersion)
	}

	sum := sha256Hex(rawTrustedRoot)
	rec := TrustRootRecord{
		RootID:         rootID,
		Version:        1,
		Status:         RootStatusActive,
		SHA256:         sum,
		UpdatedAtUTC:   now.UTC().Format(time.RFC3339Nano),
		ExpiresAtUTC:   expiresAt.UTC().Format(time.RFC3339Nano),
		Note:           note,
		TrustedRootB64: base64.StdEncoding.EncodeToString(rawTrustedRoot),
	}
	doc := TrustRootDocument{
		SchemaVersion:    TrustRootSchemaVersion,
		ProfileID:        profileID,
		UpdaterPubKeyHex: normUpdater,
		ActiveRootID:     rootID,
		ActiveVersion:    1,
		UpdatedAtUTC:     now.UTC().Format(time.RFC3339Nano),
		Records:          []TrustRootRecord{rec},
	}
	if err := s.saveLocked(doc); err != nil {
		return TrustRootRecord{}, err
	}
	s.doc = doc
	s.parsedByID[rootID] = parsed
	return rec, nil
}

// SignRootUpdate produces a domain-separated Ed25519ctx signature authorizing a monotonic root update.
func SignRootUpdate(priv ed25519.PrivateKey, profileID, rootID string, version uint64, rawTrustedRoot []byte, expiresAt time.Time) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("%w: invalid Ed25519 private key length", ErrTrustRootUnauthorized)
	}
	msg := buildRootUpdateMessage(profileID, rootID, version, sha256Hex(rawTrustedRoot), expiresAt.UTC().Format(time.RFC3339Nano))
	sig, err := priv.Sign(nil, msg, &ed25519.Options{Context: TrustRootUpdateContext})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig), nil
}

func buildRootUpdateMessage(profileID, rootID string, version uint64, sha256Sum, expiresAtUTC string) []byte {
	payload := fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", strings.TrimSpace(profileID), strings.TrimSpace(rootID), version, strings.ToLower(strings.TrimSpace(sha256Sum)), expiresAtUTC)
	h := sha256.Sum256([]byte(payload))
	return h[:]
}

// UpdateRoot monotonically advances the active TrustedRoot when no updater key is pinned.
// If the store has a pinned UpdaterPubKeyHex, UpdateRoot fails closed unless UpdateRootSigned is used.
func (s *TrustRootStore) UpdateRoot(rootID string, version uint64, rawTrustedRoot []byte, expectedSHA256 string, expiresAt, now time.Time, note string) (TrustRootRecord, error) {
	return s.UpdateRootSigned(rootID, version, rawTrustedRoot, expectedSHA256, expiresAt, now, note, "")
}

// UpdateRootSigned monotonically advances the active TrustedRoot, verifying the Ed25519ctx
// operator update signature whenever UpdaterPubKeyHex is configured on the store.
func (s *TrustRootStore) UpdateRootSigned(rootID string, version uint64, rawTrustedRoot []byte, expectedSHA256 string, expiresAt, now time.Time, note, updateSigHex string) (TrustRootRecord, error) {
	if s == nil {
		return TrustRootRecord{}, ErrTrustRootUnavailable
	}
	if strings.TrimSpace(rootID) == "" || len(rawTrustedRoot) == 0 || len(rawTrustedRoot) > MaxTrustRootFileBytes {
		return TrustRootRecord{}, fmt.Errorf("%w: invalid update inputs", ErrTrustRootCorrupt)
	}
	sum := sha256Hex(rawTrustedRoot)
	if strings.TrimSpace(expectedSHA256) != "" && !strings.EqualFold(strings.TrimSpace(expectedSHA256), sum) {
		return TrustRootRecord{}, fmt.Errorf("%w: root sha256 mismatch (got %s want %s)", ErrTrustRootCorrupt, sum, expectedSHA256)
	}
	parsed, err := root.NewTrustedRootFromJSON(rawTrustedRoot)
	if err != nil {
		return TrustRootRecord{}, fmt.Errorf("%w: parse sigstore trusted_root: %v", ErrTrustRootCorrupt, err)
	}
	if !expiresAt.UTC().After(now.UTC()) {
		return TrustRootRecord{}, fmt.Errorf("%w: updated root expires_at_utc must be in the future", ErrTrustRootStale)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := safefs.LockFile(s.lockPath, 3*time.Second)
	if err != nil {
		return TrustRootRecord{}, err
	}
	defer func() { _ = lock.Close() }()

	if err := s.reload(); err != nil {
		return TrustRootRecord{}, err
	}
	if s.doc.SchemaVersion == 0 || s.doc.ActiveVersion == 0 {
		return TrustRootRecord{}, fmt.Errorf("%w: store is not initialized", ErrTrustRootUnavailable)
	}
	expStr := expiresAt.UTC().Format(time.RFC3339Nano)
	normSig := strings.ToLower(strings.TrimSpace(updateSigHex))
	if s.doc.UpdaterPubKeyHex != "" {
		if normSig == "" {
			return TrustRootRecord{}, fmt.Errorf("%w: store pins updater key; signed update required", ErrTrustRootUnauthorized)
		}
		pubBytes, perr := hex.DecodeString(s.doc.UpdaterPubKeyHex)
		sigBytes, serr := hex.DecodeString(normSig)
		if perr != nil || serr != nil || len(pubBytes) != ed25519.PublicKeySize || len(sigBytes) != ed25519.SignatureSize {
			return TrustRootRecord{}, fmt.Errorf("%w: malformed updater key or signature hex", ErrTrustRootUnauthorized)
		}
		msg := buildRootUpdateMessage(s.doc.ProfileID, rootID, version, sum, expStr)
		if verr := ed25519.VerifyWithOptions(ed25519.PublicKey(pubBytes), msg, sigBytes, &ed25519.Options{Hash: crypto.Hash(0), Context: TrustRootUpdateContext}); verr != nil {
			return TrustRootRecord{}, fmt.Errorf("%w: invalid Ed25519ctx update signature", ErrTrustRootUnauthorized)
		}
	}
	if version <= s.doc.ActiveVersion {
		return TrustRootRecord{}, fmt.Errorf("%w: update version %d <= active version %d", ErrTrustRootRollback, version, s.doc.ActiveVersion)
	}
	for _, r := range s.doc.Records {
		if r.RootID == rootID {
			return TrustRootRecord{}, fmt.Errorf("%w: root_id %q already used", ErrTrustRootRollback, rootID)
		}
	}

	updatedRecords := make([]TrustRootRecord, 0, len(s.doc.Records)+1)
	for _, r := range s.doc.Records {
		if r.Status == RootStatusActive {
			r.Status = RootStatusRotated
		}
		updatedRecords = append(updatedRecords, r)
	}
	rec := TrustRootRecord{
		RootID:         rootID,
		Version:        version,
		Status:         RootStatusActive,
		SHA256:         sum,
		UpdatedAtUTC:   now.UTC().Format(time.RFC3339Nano),
		ExpiresAtUTC:   expStr,
		Note:           note,
		UpdateSigHex:   normSig,
		TrustedRootB64: base64.StdEncoding.EncodeToString(rawTrustedRoot),
	}
	updatedRecords = append(updatedRecords, rec)

	nextDoc := TrustRootDocument{
		SchemaVersion:    TrustRootSchemaVersion,
		ProfileID:        s.doc.ProfileID,
		UpdaterPubKeyHex: s.doc.UpdaterPubKeyHex,
		ActiveRootID:     rootID,
		ActiveVersion:    version,
		UpdatedAtUTC:     now.UTC().Format(time.RFC3339Nano),
		Records:          updatedRecords,
	}
	if err := s.saveLocked(nextDoc); err != nil {
		return TrustRootRecord{}, err
	}
	s.doc = nextDoc
	s.parsedByID[rootID] = parsed
	return rec, nil
}

// RevokeRoot marks rootID REVOKED or RETIRED and refuses active verification with it immediately.
func (s *TrustRootStore) RevokeRoot(rootID, targetStatus string, now time.Time) error {
	if s == nil {
		return ErrTrustRootUnavailable
	}
	if targetStatus != RootStatusRevoked && targetStatus != RootStatusRetired {
		return fmt.Errorf("%w: status must be REVOKED or RETIRED", ErrTrustRootCorrupt)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := safefs.LockFile(s.lockPath, 3*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()

	if err := s.reload(); err != nil {
		return err
	}
	found := false
	nextRecords := make([]TrustRootRecord, len(s.doc.Records))
	copy(nextRecords, s.doc.Records)
	nextActive := s.doc.ActiveRootID
	for i := range nextRecords {
		if nextRecords[i].RootID == rootID {
			nextRecords[i].Status = targetStatus
			found = true
			if nextActive == rootID {
				nextActive = ""
			}
		}
	}
	if !found {
		return fmt.Errorf("%w: unknown root_id %q", ErrTrustRootUnavailable, rootID)
	}
	nextDoc := s.doc
	nextDoc.ActiveRootID = nextActive
	nextDoc.Records = nextRecords
	nextDoc.UpdatedAtUTC = now.UTC().Format(time.RFC3339Nano)
	if err := s.saveLocked(nextDoc); err != nil {
		return err
	}
	s.doc = nextDoc
	return nil
}

// ActiveTrustedMaterial returns the active non-expired TrustedRoot material, failing closed on corruption,
// revocation, missing active root, or expiration unless allowStaleForHistorical is explicitly enabled for rotated/expired audit checks.
func (s *TrustRootStore) ActiveTrustedMaterial(now time.Time, allowHistoricalRootID string) (root.TrustedMaterial, TrustRootRecord, error) {
	if s == nil {
		return nil, TrustRootRecord{}, ErrTrustRootUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := safefs.LockFile(s.lockPath, 3*time.Second)
	if err != nil {
		return nil, TrustRootRecord{}, err
	}
	defer func() { _ = lock.Close() }()

	if err := s.reload(); err != nil {
		return nil, TrustRootRecord{}, err
	}
	if len(s.doc.Records) == 0 {
		return nil, TrustRootRecord{}, ErrTrustRootUnavailable
	}

	targetID := s.doc.ActiveRootID
	historicalMode := false
	if strings.TrimSpace(allowHistoricalRootID) != "" {
		targetID = strings.TrimSpace(allowHistoricalRootID)
		historicalMode = true
	}
	if targetID == "" {
		return nil, TrustRootRecord{}, fmt.Errorf("%w: no active trusted root configured", ErrTrustRootRevoked)
	}

	var rec *TrustRootRecord
	for i := range s.doc.Records {
		if s.doc.Records[i].RootID == targetID {
			rec = &s.doc.Records[i]
			break
		}
	}
	if rec == nil {
		return nil, TrustRootRecord{}, fmt.Errorf("%w: root %q not found", ErrTrustRootUnavailable, targetID)
	}
	if rec.Status == RootStatusRevoked {
		return nil, *rec, fmt.Errorf("%w: root %q is REVOKED", ErrTrustRootRevoked, rec.RootID)
	}
	if rec.Status == RootStatusRetired && !historicalMode {
		return nil, *rec, fmt.Errorf("%w: root %q is RETIRED for active admissions", ErrTrustRootRevoked, rec.RootID)
	}
	if !historicalMode && rec.Status != RootStatusActive {
		return nil, *rec, fmt.Errorf("%w: root %q status %s is not ACTIVE", ErrTrustRootRevoked, rec.RootID, rec.Status)
	}

	exp, err := time.Parse(time.RFC3339Nano, rec.ExpiresAtUTC)
	if err != nil {
		return nil, *rec, fmt.Errorf("%w: invalid expires_at_utc on root %q", ErrTrustRootCorrupt, rec.RootID)
	}
	if !historicalMode && now.UTC().After(exp.UTC()) {
		return nil, *rec, fmt.Errorf("%w: root %q expired at %s", ErrTrustRootStale, rec.RootID, rec.ExpiresAtUTC)
	}

	parsed := s.parsedByID[rec.RootID]
	if parsed == nil {
		return nil, *rec, fmt.Errorf("%w: parsed material unavailable for root %q", ErrTrustRootCorrupt, rec.RootID)
	}
	return parsed, *rec, nil
}

// Document returns a defensive copy of the current TrustRootDocument.
func (s *TrustRootStore) Document() TrustRootDocument {
	if s == nil {
		return TrustRootDocument{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.doc
	if len(s.doc.Records) > 0 {
		out.Records = append([]TrustRootRecord(nil), s.doc.Records...)
	}
	return out
}

func (s *TrustRootStore) reload() error {
	info, err := os.Lstat(s.manifest)
	if os.IsNotExist(err) {
		s.doc = TrustRootDocument{}
		s.parsedByID = make(map[string]*root.TrustedRoot)
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlinked manifest %q rejected", ErrTrustRootCorrupt, s.manifest)
	}

	raw, err := safefs.ReadBoundedFile(s.manifest, MaxTrustRootFileBytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTrustRootCorrupt, err)
	}
	var doc TrustRootDocument
	if err := safefs.DecodeStrictJSON(raw, MaxTrustRootFileBytes, &doc); err != nil {
		return fmt.Errorf("%w: decode manifest: %v", ErrTrustRootCorrupt, err)
	}
	if doc.SchemaVersion != TrustRootSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrTrustRootCorrupt, doc.SchemaVersion)
	}

	parsed := make(map[string]*root.TrustedRoot, len(doc.Records))
	for _, r := range doc.Records {
		rawRoot, decErr := base64.StdEncoding.DecodeString(r.TrustedRootB64)
		if decErr != nil {
			return fmt.Errorf("%w: decode base64 trusted_root in %q: %v", ErrTrustRootCorrupt, r.RootID, decErr)
		}
		if sha256Hex(rawRoot) != strings.ToLower(r.SHA256) {
			return fmt.Errorf("%w: digest integrity mismatch on root %q", ErrTrustRootCorrupt, r.RootID)
		}
		tr, err := root.NewTrustedRootFromJSON(rawRoot)
		if err != nil {
			return fmt.Errorf("%w: invalid sigstore trusted_root in %q: %v", ErrTrustRootCorrupt, r.RootID, err)
		}
		parsed[r.RootID] = tr
	}
	s.doc = doc
	s.parsedByID = parsed
	return nil
}

func (s *TrustRootStore) saveLocked(doc TrustRootDocument) error {
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return safefs.WriteAtomicReplace(s.manifest, encoded, 0o600, ".trustroots-*.tmp")
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
