// Package keyring implements local trusted Ed25519 signing identity and key
// lifecycle management (init, public-key registration, rotation, revocation, and
// RFC 8032 Ed25519ctx context-separated signing/verification).
//
// Security model: public trust anchors live in keyring.json without private key
// bytes. Private Ed25519 seeds live strictly in keys/<key_id>.key.json created
// with owner-only permissions (0700 dirs, 0600 files). Private keys do not grant
// protection against same-UID host malware outside Linux CONFINED sandboxes, and
// Windows permission bits do not enforce POSIX isolation.
package keyring

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

	"github.com/kernveil/kernveil/internal/safefs"
)

const (
	SchemaVersion      = 1
	AlgorithmEd25519   = "Ed25519ctx"
	MaxManifestBytes   = 1 << 20 // 1 MiB
	MaxPrivateKeyBytes = 4096
	MaxKeys            = 256

	StatusActive  = "ACTIVE"
	StatusRotated = "ROTATED"
	StatusRevoked = "REVOKED"

	// Explicit key purposes prevent capability keys from signing audit checkpoints
	// or evidence bundles and prevent checkpoint/evidence keys from signing capabilities.
	PurposeCapability = "capability"
	PurposeCheckpoint = "audit_checkpoint"
	PurposeEvidence   = "evidence"

	keyIDDomainTag = "kernveil-ed25519-pub-v1\x00"
)

var (
	ErrUnknownIssuer      = errors.New("keyring: unknown or untrusted issuer")
	ErrUnknownKey         = errors.New("keyring: unknown key id")
	ErrKeyRevoked         = errors.New("keyring: signing key is revoked")
	ErrKeyNotActive       = errors.New("keyring: signing key is not active")
	ErrKeyPurposeMismatch = errors.New("keyring: signing key purpose mismatch")
	ErrPrivateKeyMissing  = errors.New("keyring: private signing key is unavailable")
	ErrInvalidSignature   = errors.New("keyring: invalid cryptographic signature")
	ErrUnsupportedAlg     = errors.New("keyring: unsupported signature algorithm")
	ErrManifestCorrupt    = errors.New("keyring: manifest is corrupt or invalid")
	ErrActiveKeyExists    = errors.New("keyring: active key already exists for issuer; use rotate")
	ErrInvalidContext     = errors.New("keyring: signature context is required and <= 255 bytes")
)

// PublicKeyRecord holds verified public metadata for one signing identity.
// No private key material is ever stored in PublicKeyRecord or keyring.json.
type PublicKeyRecord struct {
	KeyID         string `json:"key_id"`
	Issuer        string `json:"issuer"`
	Algorithm     string `json:"algorithm"`
	Purpose       string `json:"purpose,omitempty"`
	PublicKeyB64  string `json:"public_key_b64"`
	Status        string `json:"status"`
	HasPrivateKey bool   `json:"has_private_key"`
	CreatedAtUTC  string `json:"created_at_utc"`
	RotatedAtUTC  string `json:"rotated_at_utc,omitempty"`
	RevokedAtUTC  string `json:"revoked_at_utc,omitempty"`
	RevokedReason string `json:"revoked_reason,omitempty"`
}

// Manifest is persisted at <dir>/keyring.json.
type Manifest struct {
	SchemaVersion int               `json:"schema_version"`
	UpdatedAtUTC  string            `json:"updated_at_utc"`
	Keys          []PublicKeyRecord `json:"keys"`
}

type privateKeyFile struct {
	SchemaVersion int    `json:"schema_version"`
	KeyID         string `json:"key_id"`
	Issuer        string `json:"issuer"`
	Algorithm     string `json:"algorithm"`
	Purpose       string `json:"purpose,omitempty"`
	SeedB64       string `json:"seed_b64"`
	CreatedAtUTC  string `json:"created_at_utc"`
}

// String redacts private seed material against accidental debug formatting.
func (privateKeyFile) String() string { return "keyring.privateKeyFile{[REDACTED]}" }

// Store manages trusted public keys and host-side Ed25519 private signing keys.
type Store struct {
	mu  sync.Mutex
	dir string
}

// Open opens or validates an identity directory. If no manifest exists yet,
// Open returns a handle with an empty read-only trust set until Init or RegisterTrustedPublicKey.
func Open(dir string) (*Store, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("keyring: directory path is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("keyring: resolve path: %w", err)
	}
	s := &Store{dir: abs}
	if _, err := os.Stat(s.manifestPath()); err == nil {
		if _, err := s.loadManifestUnlocked(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("keyring: stat manifest: %w", err)
	}
	return s, nil
}

// Dir returns the resolved keyring directory path.
func (s *Store) Dir() string {
	if s == nil {
		return ""
	}
	return s.dir
}

func (s *Store) manifestPath() string { return filepath.Join(s.dir, "keyring.json") }
func (s *Store) keysDir() string      { return filepath.Join(s.dir, "keys") }
func (s *Store) lockPath() string     { return filepath.Join(s.dir, ".keyring.lock") }

func (s *Store) privateKeyPath(keyID string) (string, error) {
	if !validKeyID(keyID) {
		return "", fmt.Errorf("%w: invalid key_id %q", ErrUnknownKey, keyID)
	}
	return filepath.Join(s.keysDir(), keyID+".key.json"), nil
}

// ComputeKeyID returns the deterministic 128-bit domain-separated SHA-256 identifier
// for a raw 32-byte Ed25519 public key.
func ComputeKeyID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("keyring: invalid Ed25519 public key length %d", len(pub))
	}
	h := sha256.New()
	h.Write([]byte(keyIDDomainTag))
	h.Write(pub)
	sum := h.Sum(nil)
	return "kvid-" + hex.EncodeToString(sum[:16]), nil
}

func validKeyID(id string) bool {
	if !strings.HasPrefix(id, "kvid-") || len(id) < 12 || len(id) > 64 {
		return false
	}
	for _, r := range id[len("kvid-"):] {
		if (r < 'a' || r > 'f') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func validIssuer(issuer string) bool {
	trimmed := strings.TrimSpace(issuer)
	return trimmed != "" && trimmed == issuer && len(trimmed) <= 128 && !strings.ContainsAny(trimmed, "\r\n\t\x00")
}

// ValidPurpose reports whether purpose is a supported explicit key purpose.
func ValidPurpose(purpose string) bool {
	switch purpose {
	case PurposeCapability, PurposeCheckpoint, PurposeEvidence:
		return true
	default:
		return false
	}
}

func purposeMatches(actual, expected string) bool {
	if expected == "" {
		return actual == "" || actual == PurposeCapability
	}
	return actual == expected
}

// Init creates a new Ed25519 signing identity for issuer. If an ACTIVE key already
// exists for issuer, Init refuses silently overwriting it and returns ErrActiveKeyExists.
func (s *Store) Init(issuer string, now time.Time) (PublicKeyRecord, error) {
	return s.initInternal(issuer, "", now)
}

// InitWithPurpose creates a new Ed25519 signing identity for issuer restricted to an explicit purpose.
func (s *Store) InitWithPurpose(issuer, purpose string, now time.Time) (PublicKeyRecord, error) {
	if !ValidPurpose(purpose) {
		return PublicKeyRecord{}, fmt.Errorf("%w: unsupported key purpose %q", ErrKeyPurposeMismatch, purpose)
	}
	return s.initInternal(issuer, purpose, now)
}

func (s *Store) initInternal(issuer, purpose string, now time.Time) (PublicKeyRecord, error) {
	if !validIssuer(issuer) {
		return PublicKeyRecord{}, errors.New("keyring: invalid issuer identity")
	}
	if err := s.ensureDirs(); err != nil {
		return PublicKeyRecord{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	defer unlock()

	m, err := s.loadOrEmptyManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	if len(m.Keys) >= MaxKeys {
		return PublicKeyRecord{}, fmt.Errorf("keyring: key limit (%d) reached", MaxKeys)
	}
	for _, k := range m.Keys {
		if k.Issuer == issuer && k.Status == StatusActive {
			return PublicKeyRecord{}, fmt.Errorf("%w: %s (key_id=%s)", ErrActiveKeyExists, issuer, k.KeyID)
		}
	}

	rec, err := s.mintKeyUnlocked(issuer, purpose, now)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	m.Keys = append(m.Keys, rec)
	m.UpdatedAtUTC = now.UTC().Format(time.RFC3339Nano)
	if err := s.saveManifestUnlocked(m); err != nil {
		return PublicKeyRecord{}, err
	}
	return rec, nil
}

// RegisterTrustedPublicKey adds an externally managed Ed25519 public key for issuer
// without storing private key bytes locally.
func (s *Store) RegisterTrustedPublicKey(issuer string, pub ed25519.PublicKey, now time.Time) (PublicKeyRecord, error) {
	return s.registerTrustedInternal(issuer, "", pub, now)
}

// RegisterTrustedPublicKeyWithPurpose registers an externally managed public key bound to a purpose.
func (s *Store) RegisterTrustedPublicKeyWithPurpose(issuer, purpose string, pub ed25519.PublicKey, now time.Time) (PublicKeyRecord, error) {
	if !ValidPurpose(purpose) {
		return PublicKeyRecord{}, fmt.Errorf("%w: unsupported key purpose %q", ErrKeyPurposeMismatch, purpose)
	}
	return s.registerTrustedInternal(issuer, purpose, pub, now)
}

func (s *Store) registerTrustedInternal(issuer, purpose string, pub ed25519.PublicKey, now time.Time) (PublicKeyRecord, error) {
	if !validIssuer(issuer) {
		return PublicKeyRecord{}, errors.New("keyring: invalid issuer identity")
	}
	keyID, err := ComputeKeyID(pub)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	if err := s.ensureDirs(); err != nil {
		return PublicKeyRecord{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	defer unlock()

	m, err := s.loadOrEmptyManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	if len(m.Keys) >= MaxKeys {
		return PublicKeyRecord{}, fmt.Errorf("keyring: key limit (%d) reached", MaxKeys)
	}
	for _, k := range m.Keys {
		if k.KeyID == keyID {
			if k.Issuer != issuer {
				return PublicKeyRecord{}, fmt.Errorf("keyring: key %s already bound to different issuer", keyID)
			}
			if k.Purpose != purpose {
				return PublicKeyRecord{}, fmt.Errorf("%w: key %s already bound to purpose %q", ErrKeyPurposeMismatch, keyID, k.Purpose)
			}
			return k, nil
		}
	}
	rec := PublicKeyRecord{
		KeyID:         keyID,
		Issuer:        issuer,
		Algorithm:     AlgorithmEd25519,
		Purpose:       purpose,
		PublicKeyB64:  base64.StdEncoding.EncodeToString(pub),
		Status:        StatusActive,
		HasPrivateKey: false,
		CreatedAtUTC:  now.UTC().Format(time.RFC3339Nano),
	}
	m.Keys = append(m.Keys, rec)
	m.UpdatedAtUTC = now.UTC().Format(time.RFC3339Nano)
	if err := s.saveManifestUnlocked(m); err != nil {
		return PublicKeyRecord{}, err
	}
	return rec, nil
}

// Rotate creates a new ACTIVE Ed25519 key for issuer and transitions any previous
// ACTIVE key for that issuer to ROTATED (or REVOKED if revokePrevious is true).
func (s *Store) Rotate(issuer, reason string, revokePrevious bool, now time.Time) (PublicKeyRecord, []PublicKeyRecord, error) {
	if !validIssuer(issuer) {
		return PublicKeyRecord{}, nil, errors.New("keyring: invalid issuer identity")
	}
	if err := s.ensureDirs(); err != nil {
		return PublicKeyRecord{}, nil, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return PublicKeyRecord{}, nil, err
	}
	defer unlock()

	m, err := s.loadManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, nil, err
	}
	if len(m.Keys) >= MaxKeys {
		return PublicKeyRecord{}, nil, fmt.Errorf("keyring: key limit (%d) reached", MaxKeys)
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	var prev []PublicKeyRecord
	foundIssuer := false
	inheritedPurpose := ""
	for i := range m.Keys {
		if m.Keys[i].Issuer != issuer {
			continue
		}
		foundIssuer = true
		if inheritedPurpose == "" && m.Keys[i].Purpose != "" {
			inheritedPurpose = m.Keys[i].Purpose
		}
		if m.Keys[i].Status == StatusActive {
			if revokePrevious {
				m.Keys[i].Status = StatusRevoked
				m.Keys[i].RevokedAtUTC = ts
				m.Keys[i].RevokedReason = sanitizeReason(reason, "rotated with immediate revocation")
			} else {
				m.Keys[i].Status = StatusRotated
				m.Keys[i].RotatedAtUTC = ts
			}
			prev = append(prev, m.Keys[i])
		}
	}
	if !foundIssuer {
		return PublicKeyRecord{}, nil, fmt.Errorf("%w: %s", ErrUnknownIssuer, issuer)
	}

	rec, err := s.mintKeyUnlocked(issuer, inheritedPurpose, now)
	if err != nil {
		return PublicKeyRecord{}, nil, err
	}
	m.Keys = append(m.Keys, rec)
	m.UpdatedAtUTC = ts
	if err := s.saveManifestUnlocked(m); err != nil {
		return PublicKeyRecord{}, nil, err
	}
	return rec, prev, nil
}

// Revoke irreversibly marks keyID as REVOKED in the manifest.
func (s *Store) Revoke(keyID, reason string, now time.Time) (PublicKeyRecord, error) {
	if !validKeyID(keyID) {
		return PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
	}
	if err := s.ensureDirs(); err != nil {
		return PublicKeyRecord{}, err
	}
	unlock, err := s.acquireLock()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	defer unlock()

	m, err := s.loadManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	for i := range m.Keys {
		if m.Keys[i].KeyID != keyID {
			continue
		}
		if m.Keys[i].Status == StatusRevoked {
			return m.Keys[i], nil
		}
		m.Keys[i].Status = StatusRevoked
		m.Keys[i].RevokedAtUTC = ts
		m.Keys[i].RevokedReason = sanitizeReason(reason, "administratively revoked")
		m.UpdatedAtUTC = ts
		if err := s.saveManifestUnlocked(m); err != nil {
			return PublicKeyRecord{}, err
		}
		return m.Keys[i], nil
	}
	return PublicKeyRecord{}, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
}

// ListKeys returns all public key records sorted newest-first without exposing secrets.
func (s *Store) ListKeys() ([]PublicKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(s.manifestPath()); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	m, err := s.loadManifestUnlocked()
	if err != nil {
		return nil, err
	}
	out := make([]PublicKeyRecord, len(m.Keys))
	copy(out, m.Keys)
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtUTC > out[j].CreatedAtUTC })
	return out, nil
}

// InspectKey returns public metadata for keyID.
func (s *Store) InspectKey(keyID string) (PublicKeyRecord, error) {
	if !validKeyID(keyID) {
		return PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.loadManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	for _, k := range m.Keys {
		if k.KeyID == keyID {
			return k, nil
		}
	}
	return PublicKeyRecord{}, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
}

// ActiveKeyForIssuer returns the ACTIVE key record for issuer.
func (s *Store) ActiveKeyForIssuer(issuer string) (PublicKeyRecord, error) {
	if !validIssuer(issuer) {
		return PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnknownIssuer, issuer)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.loadManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	for _, k := range m.Keys {
		if k.Issuer == issuer && k.Status == StatusActive {
			return k, nil
		}
	}
	return PublicKeyRecord{}, fmt.Errorf("%w: no active key for %s", ErrKeyNotActive, issuer)
}

// Sign creates an RFC 8032 Ed25519ctx signature over payload using an ACTIVE signing key
// belonging to issuer. Non-active (ROTATED or REVOKED) keys and dedicated non-capability
// keys (e.g. checkpoint/evidence keys) cannot sign general/capability artifacts.
func (s *Store) Sign(issuer, keyID, contextStr string, payload []byte) ([]byte, PublicKeyRecord, error) {
	return s.signInternal(issuer, keyID, "", contextStr, payload)
}

// SignWithPurpose creates an RFC 8032 Ed25519ctx signature over payload using an ACTIVE
// signing key bound to expectedPurpose (such as PurposeCheckpoint or PurposeEvidence).
func (s *Store) SignWithPurpose(issuer, keyID, expectedPurpose, contextStr string, payload []byte) ([]byte, PublicKeyRecord, error) {
	if !ValidPurpose(expectedPurpose) {
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: unsupported key purpose %q", ErrKeyPurposeMismatch, expectedPurpose)
	}
	return s.signInternal(issuer, keyID, expectedPurpose, contextStr, payload)
}

func (s *Store) signInternal(issuer, keyID, expectedPurpose, contextStr string, payload []byte) ([]byte, PublicKeyRecord, error) {
	if contextStr == "" || len(contextStr) > 255 {
		return nil, PublicKeyRecord{}, ErrInvalidContext
	}
	if !validIssuer(issuer) {
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnknownIssuer, issuer)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	m, err := s.loadManifestUnlocked()
	if err != nil {
		return nil, PublicKeyRecord{}, err
	}
	var rec *PublicKeyRecord
	for i := range m.Keys {
		k := &m.Keys[i]
		if keyID != "" && k.KeyID != keyID {
			continue
		}
		if k.Issuer != issuer {
			if keyID != "" {
				return nil, PublicKeyRecord{}, fmt.Errorf("%w: key %s belongs to %q not %q", ErrUnknownIssuer, keyID, k.Issuer, issuer)
			}
			continue
		}
		if k.Status == StatusActive {
			if !purposeMatches(k.Purpose, expectedPurpose) {
				if keyID != "" {
					return nil, PublicKeyRecord{}, fmt.Errorf("%w: key %s purpose %q does not match expected %q", ErrKeyPurposeMismatch, k.KeyID, k.Purpose, expectedPurpose)
				}
				continue
			}
			rec = k
			break
		}
		if keyID != "" {
			if k.Status == StatusRevoked {
				return nil, PublicKeyRecord{}, fmt.Errorf("%w: %s", ErrKeyRevoked, keyID)
			}
			return nil, PublicKeyRecord{}, fmt.Errorf("%w: %s (status=%s)", ErrKeyNotActive, keyID, k.Status)
		}
	}
	if rec == nil {
		if keyID != "" {
			return nil, PublicKeyRecord{}, fmt.Errorf("%w: no matching key %s for issuer %q", ErrUnknownKey, keyID, issuer)
		}
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: no active key for issuer %q (purpose=%q)", ErrKeyNotActive, issuer, expectedPurpose)
	}
	privPath, err := s.privateKeyPath(rec.KeyID)
	if err != nil {
		return nil, PublicKeyRecord{}, err
	}
	privData, err := safefs.ReadBoundedFile(privPath, MaxPrivateKeyBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, PublicKeyRecord{}, fmt.Errorf("%w: %s", ErrPrivateKeyMissing, rec.KeyID)
		}
		return nil, PublicKeyRecord{}, fmt.Errorf("keyring: read private key: %w", err)
	}
	var kf privateKeyFile
	if err := safefs.DecodeStrictJSON(privData, MaxPrivateKeyBytes, &kf); err != nil {
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: private key corrupt: %v", ErrManifestCorrupt, err)
	}
	if kf.SchemaVersion != SchemaVersion || kf.KeyID != rec.KeyID || kf.Issuer != rec.Issuer || kf.Algorithm != AlgorithmEd25519 || kf.Purpose != rec.Purpose {
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: private key metadata mismatch", ErrManifestCorrupt)
	}
	seed, err := base64.StdEncoding.DecodeString(kf.SeedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: invalid Ed25519 seed", ErrManifestCorrupt)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	// Verify private key matches public key in manifest before signing.
	pubBytes, _ := base64.StdEncoding.DecodeString(rec.PublicKeyB64)
	derivedPub := priv.Public().(ed25519.PublicKey)
	if !bytes.Equal(pubBytes, derivedPub) {
		return nil, PublicKeyRecord{}, fmt.Errorf("%w: private/public key pair mismatch", ErrManifestCorrupt)
	}

	sig, err := priv.Sign(rand.Reader, payload, &ed25519.Options{Hash: crypto.Hash(0), Context: contextStr})
	if err != nil {
		return nil, PublicKeyRecord{}, fmt.Errorf("keyring: sign payload: %w", err)
	}
	return sig, *rec, nil
}

// Verify checks an RFC 8032 Ed25519ctx signature against the local trusted keyring.
// Untrusted tokens cannot inject their own public key; key lookup is strictly by (issuer, keyID).
// REVOKED keys always fail closed. ROTATED keys fail when allowRotated is false.
// Dedicated non-capability keys (checkpoint/evidence) are rejected unless VerifyWithPurpose is used.
func (s *Store) Verify(issuer, keyID, algorithm, contextStr string, payload, sig []byte, allowRotated bool) (PublicKeyRecord, error) {
	return s.verifyInternal(issuer, keyID, "", algorithm, contextStr, payload, sig, allowRotated)
}

// VerifyWithPurpose checks an RFC 8032 Ed25519ctx signature against a key explicitly bound to expectedPurpose.
func (s *Store) VerifyWithPurpose(issuer, keyID, expectedPurpose, algorithm, contextStr string, payload, sig []byte, allowRotated bool) (PublicKeyRecord, error) {
	if !ValidPurpose(expectedPurpose) {
		return PublicKeyRecord{}, fmt.Errorf("%w: unsupported key purpose %q", ErrKeyPurposeMismatch, expectedPurpose)
	}
	return s.verifyInternal(issuer, keyID, expectedPurpose, algorithm, contextStr, payload, sig, allowRotated)
}

func (s *Store) verifyInternal(issuer, keyID, expectedPurpose, algorithm, contextStr string, payload, sig []byte, allowRotated bool) (PublicKeyRecord, error) {
	if algorithm != AlgorithmEd25519 {
		return PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnsupportedAlg, algorithm)
	}
	if contextStr == "" || len(contextStr) > 255 {
		return PublicKeyRecord{}, ErrInvalidContext
	}
	if len(sig) != ed25519.SignatureSize {
		return PublicKeyRecord{}, fmt.Errorf("%w: signature length %d", ErrInvalidSignature, len(sig))
	}
	if !validIssuer(issuer) {
		return PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnknownIssuer, issuer)
	}
	if !validKeyID(keyID) {
		return PublicKeyRecord{}, fmt.Errorf("%w: %q", ErrUnknownKey, keyID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	m, err := s.loadManifestUnlocked()
	if err != nil {
		return PublicKeyRecord{}, err
	}
	for _, k := range m.Keys {
		if k.KeyID != keyID {
			continue
		}
		if k.Issuer != issuer {
			return PublicKeyRecord{}, fmt.Errorf("%w: issuer mismatch for key %s", ErrUnknownIssuer, keyID)
		}
		if !purposeMatches(k.Purpose, expectedPurpose) {
			return PublicKeyRecord{}, fmt.Errorf("%w: key %s purpose %q does not match expected %q", ErrKeyPurposeMismatch, keyID, k.Purpose, expectedPurpose)
		}
		if k.Algorithm != AlgorithmEd25519 {
			return PublicKeyRecord{}, fmt.Errorf("%w: manifest key algorithm %q", ErrUnsupportedAlg, k.Algorithm)
		}
		switch k.Status {
		case StatusActive:
		case StatusRotated:
			if !allowRotated {
				return PublicKeyRecord{}, fmt.Errorf("%w: key %s is ROTATED", ErrKeyNotActive, keyID)
			}
		case StatusRevoked:
			return PublicKeyRecord{}, fmt.Errorf("%w: key %s revoked (%s)", ErrKeyRevoked, keyID, k.RevokedReason)
		default:
			return PublicKeyRecord{}, fmt.Errorf("%w: unknown status %q", ErrManifestCorrupt, k.Status)
		}

		pubBytes, err := base64.StdEncoding.DecodeString(k.PublicKeyB64)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return PublicKeyRecord{}, fmt.Errorf("%w: invalid stored public key", ErrManifestCorrupt)
		}
		if err := ed25519.VerifyWithOptions(ed25519.PublicKey(pubBytes), payload, sig, &ed25519.Options{Hash: crypto.Hash(0), Context: contextStr}); err != nil {
			return PublicKeyRecord{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
		}
		return k, nil
	}
	return PublicKeyRecord{}, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
}

func (s *Store) mintKeyUnlocked(issuer, purpose string, now time.Time) (PublicKeyRecord, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return PublicKeyRecord{}, fmt.Errorf("keyring: generate Ed25519 key: %w", err)
	}
	keyID, err := ComputeKeyID(pub)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	privPath, err := s.privateKeyPath(keyID)
	if err != nil {
		return PublicKeyRecord{}, err
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	kf := privateKeyFile{
		SchemaVersion: SchemaVersion,
		KeyID:         keyID,
		Issuer:        issuer,
		Algorithm:     AlgorithmEd25519,
		Purpose:       purpose,
		SeedB64:       base64.StdEncoding.EncodeToString(priv.Seed()),
		CreatedAtUTC:  ts,
	}
	rawKey, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return PublicKeyRecord{}, fmt.Errorf("keyring: encode private key: %w", err)
	}
	rawKey = append(rawKey, '\n')
	if err := safefs.WriteExclusiveFile(privPath, rawKey, 0o600, true); err != nil {
		return PublicKeyRecord{}, fmt.Errorf("keyring: persist private key: %w", err)
	}
	return PublicKeyRecord{
		KeyID:         keyID,
		Issuer:        issuer,
		Algorithm:     AlgorithmEd25519,
		Purpose:       purpose,
		PublicKeyB64:  base64.StdEncoding.EncodeToString(pub),
		Status:        StatusActive,
		HasPrivateKey: true,
		CreatedAtUTC:  ts,
	}, nil
}

func (s *Store) ensureDirs() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("keyring: create dir: %w", err)
	}
	if err := os.MkdirAll(s.keysDir(), 0o700); err != nil {
		return fmt.Errorf("keyring: create keys dir: %w", err)
	}
	return nil
}

func (s *Store) acquireLock() (func(), error) {
	s.mu.Lock()
	fl, err := safefs.LockFile(s.lockPath(), 5*time.Second)
	if err != nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("keyring: %w", err)
	}
	return func() {
		_ = fl.Close()
		s.mu.Unlock()
	}, nil
}

func (s *Store) loadOrEmptyManifestUnlocked() (Manifest, error) {
	if _, err := os.Stat(s.manifestPath()); errors.Is(err, os.ErrNotExist) {
		return Manifest{SchemaVersion: SchemaVersion}, nil
	}
	return s.loadManifestUnlocked()
}

func (s *Store) loadManifestUnlocked() (Manifest, error) {
	data, err := safefs.ReadBoundedFile(s.manifestPath(), MaxManifestBytes)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrManifestCorrupt, err)
	}
	var m Manifest
	if err := safefs.DecodeStrictJSON(data, MaxManifestBytes, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrManifestCorrupt, err)
	}
	if m.SchemaVersion != SchemaVersion {
		return Manifest{}, fmt.Errorf("%w: unsupported schema_version %d", ErrManifestCorrupt, m.SchemaVersion)
	}
	seen := make(map[string]struct{}, len(m.Keys))
	for _, k := range m.Keys {
		if !validKeyID(k.KeyID) || !validIssuer(k.Issuer) {
			return Manifest{}, fmt.Errorf("%w: invalid entry %q/%q", ErrManifestCorrupt, k.Issuer, k.KeyID)
		}
		if k.Purpose != "" && !ValidPurpose(k.Purpose) {
			return Manifest{}, fmt.Errorf("%w: invalid purpose %q on key %s", ErrManifestCorrupt, k.Purpose, k.KeyID)
		}
		if _, dup := seen[k.KeyID]; dup {
			return Manifest{}, fmt.Errorf("%w: duplicate key_id %s", ErrManifestCorrupt, k.KeyID)
		}
		seen[k.KeyID] = struct{}{}
	}
	return m, nil
}

func (s *Store) saveManifestUnlocked(m Manifest) error {
	m.SchemaVersion = SchemaVersion
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("keyring: encode manifest: %w", err)
	}
	data = append(data, '\n')
	return safefs.WriteAtomicReplace(s.manifestPath(), data, 0o600, ".keyring-tmp-*")
}

func sanitizeReason(r, fallback string) string {
	r = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(r, "\n", " "), "\r", " "))
	if r == "" {
		return fallback
	}
	if len(r) > 256 {
		return r[:256]
	}
	return r
}
