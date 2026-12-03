// Package tooltrust implements KERNVEIL's explicit tool trust state machine and its
// durable, fail-closed trust store.
//
// Trust is never granted by discovery, by a tool description, by an annotation, or by
// an upstream server. Only an explicit administrative enrollment creates a TRUSTED
// record, and only an exact fingerprint match under the recorded profile keeps that
// record authoritative. Unknown, unreadable, malformed, or digest-inconsistent trust
// storage fails closed: every protected tool call is treated as untrusted.
package tooltrust

import (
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

	"github.com/kernveil/kernveil/internal/fingerprint"
	"github.com/kernveil/kernveil/internal/identity"
)

// State is an explicit tool trust state.
type State string

const (
	// StateUnknown means no local trust record exists for the tool.
	StateUnknown State = "UNKNOWN"
	// StateDiscovered means the tool was seen but never explicitly enrolled.
	StateDiscovered State = "DISCOVERED"
	// StateTrusted means an exact trusted fingerprint was explicitly enrolled.
	StateTrusted State = "TRUSTED"
	// StateChanged means a trust record exists but the observed fingerprint differs.
	StateChanged State = "CHANGED"
	// StateRevoked means trust was explicitly withdrawn.
	StateRevoked State = "REVOKED"
	// StateUnavailable means the trust store could not be consulted or the tool was
	// absent from a successful discovery refresh.
	StateUnavailable State = "UNAVAILABLE"
)

// StoreSchemaVersion is the on-disk trust store schema.
const StoreSchemaVersion = 1

// ErrTrustStoreCorrupt indicates fail-closed trust-store corruption.
var ErrTrustStoreCorrupt = errors.New("tool trust store is corrupt or integrity check failed")

// Record binds a tool identity to an explicitly trusted definition fingerprint.
type Record struct {
	ServerID       string `json:"server_id"`
	ToolName       string `json:"tool_name"`
	Fingerprint    string `json:"fingerprint"`
	ProfileVersion string `json:"fingerprint_profile"`
	PolicyVersion  string `json:"policy_version,omitempty"`
	State          State  `json:"state"`
	TrustedAtUTC   string `json:"trusted_at_utc,omitempty"`
	Source         string `json:"source"`
	Note           string `json:"note,omitempty"`
}

// Key scopes a trust record by configured server identity and tool name.
type Key struct {
	ServerID string
	ToolName string
}

func (k Key) String() string { return k.ServerID + "/" + k.ToolName }

type fileFormat struct {
	SchemaVersion int      `json:"schema_version"`
	Records       []Record `json:"records"`
	Digest        string   `json:"digest"`
}

// Store is a concurrency-safe persistent trust store.
type Store struct {
	mu          sync.Mutex
	path        string
	records     map[Key]Record
	broken      error
	modTime     time.Time
	size        int64
	fileExisted bool
}

// Open loads a trust store from path. A missing file yields an empty store (all tools
// UNKNOWN). An unreadable, malformed, or digest-inconsistent file yields an error AND a
// store whose every lookup fails closed.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("trust store path is required")
	}
	s := &Store{path: path, records: make(map[Key]Record)}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if info, statErr := os.Stat(path); statErr == nil {
				s.modTime, s.size = info.ModTime(), info.Size()
			}
			return s, nil
		}
		s.broken = fmt.Errorf("%w: %v", ErrTrustStoreCorrupt, err)
		return s, s.broken
	}
	if info, statErr := os.Stat(path); statErr == nil {
		s.modTime, s.size = info.ModTime(), info.Size()
		s.fileExisted = true
	}
	if len(data) == 0 {
		s.broken = fmt.Errorf("%w: empty trust store file", ErrTrustStoreCorrupt)
		return s, s.broken
	}

	var ff fileFormat
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ff); err != nil {
		s.broken = fmt.Errorf("%w: decode: %v", ErrTrustStoreCorrupt, err)
		return s, s.broken
	}
	if ff.SchemaVersion != StoreSchemaVersion {
		s.broken = fmt.Errorf("%w: unsupported schema_version %d", ErrTrustStoreCorrupt, ff.SchemaVersion)
		return s, s.broken
	}
	want, err := digestRecords(ff.Records)
	if err != nil {
		s.broken = fmt.Errorf("%w: %v", ErrTrustStoreCorrupt, err)
		return s, s.broken
	}
	if ff.Digest != want {
		s.broken = fmt.Errorf("%w: record digest mismatch", ErrTrustStoreCorrupt)
		return s, s.broken
	}
	for _, r := range ff.Records {
		if err := validateRecord(r); err != nil {
			s.broken = fmt.Errorf("%w: %v", ErrTrustStoreCorrupt, err)
			return s, s.broken
		}
		s.records[Key{ServerID: r.ServerID, ToolName: r.ToolName}] = r
	}
	return s, nil
}

func validateRecord(r Record) error {
	if strings.TrimSpace(r.ServerID) == "" || strings.TrimSpace(r.ToolName) == "" {
		return errors.New("trust record requires server_id and tool_name")
	}
	switch r.State {
	case StateTrusted, StateRevoked, StateDiscovered:
	default:
		return fmt.Errorf("unsupported persisted trust state %q", r.State)
	}
	if r.State == StateTrusted && len(r.Fingerprint) != 64 {
		return errors.New("trusted record requires a 64-hex-char fingerprint")
	}
	if r.State == StateTrusted && r.ProfileVersion != fingerprint.ProfileVersion {
		return fmt.Errorf("trusted record profile %q does not match %q", r.ProfileVersion, fingerprint.ProfileVersion)
	}
	return nil
}

func digestRecords(records []Record) (string, error) {
	sorted := make([]Record, len(records))
	copy(sorted, records)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].ServerID != sorted[j].ServerID {
			return sorted[i].ServerID < sorted[j].ServerID
		}
		return sorted[i].ToolName < sorted[j].ToolName
	})
	payload := make([]any, 0, len(sorted))
	for _, r := range sorted {
		payload = append(payload, map[string]any{
			"server_id":           r.ServerID,
			"tool_name":           r.ToolName,
			"fingerprint":         r.Fingerprint,
			"fingerprint_profile": r.ProfileVersion,
			"policy_version":      r.PolicyVersion,
			"state":               string(r.State),
			"trusted_at_utc":      r.TrustedAtUTC,
			"source":              r.Source,
			"note":                r.Note,
		})
	}
	canon, err := identity.MarshalCanonical(map[string]any{
		"schema_version": StoreSchemaVersion,
		"records":        payload,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Evaluate resolves the trust state for an observed fingerprint.
// The on-disk store is re-read when its metadata changes so that an out-of-band
// administrative revocation or enrollment takes effect without restarting the gateway.
func (s *Store) Evaluate(serverID, toolName, observedFingerprint string) (State, Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfChangedLocked()
	if s.broken != nil {
		return StateUnavailable, Record{}
	}
	r, ok := s.records[Key{ServerID: serverID, ToolName: toolName}]
	if !ok {
		return StateUnknown, Record{}
	}
	switch r.State {
	case StateRevoked:
		return StateRevoked, r
	case StateDiscovered:
		return StateDiscovered, r
	case StateTrusted:
		if r.Fingerprint == "" || observedFingerprint == "" {
			return StateChanged, r
		}
		if r.Fingerprint == observedFingerprint && r.ProfileVersion == fingerprint.ProfileVersion {
			return StateTrusted, r
		}
		return StateChanged, r
	default:
		return StateUnavailable, r
	}
}

// reloadIfChangedLocked re-reads the trust store when its file identity or size changed.
// A reload that fails integrity checks permanently marks the store broken (fail closed)
// until an operator repairs the file and a fresh store is opened.
func (s *Store) reloadIfChangedLocked() {
	if s.broken != nil {
		return
	}
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// A store that existed on disk and then disappeared must fail closed. A store
			// that was never persisted (for example a fresh in-memory enrollment) is fine.
			if s.fileExisted {
				s.broken = fmt.Errorf("%w: trust store file disappeared after load", ErrTrustStoreCorrupt)
			}
		}
		return
	}
	s.fileExisted = true
	if info.ModTime().Equal(s.modTime) && info.Size() == s.size {
		return
	}
	s.modTime, s.size = info.ModTime(), info.Size()

	data, err := os.ReadFile(s.path)
	if err != nil {
		s.broken = fmt.Errorf("%w: reload: %v", ErrTrustStoreCorrupt, err)
		return
	}
	var ff fileFormat
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ff); err != nil {
		s.broken = fmt.Errorf("%w: reload decode: %v", ErrTrustStoreCorrupt, err)
		return
	}
	if ff.SchemaVersion != StoreSchemaVersion {
		s.broken = fmt.Errorf("%w: reload unsupported schema_version %d", ErrTrustStoreCorrupt, ff.SchemaVersion)
		return
	}
	want, err := digestRecords(ff.Records)
	if err != nil || want != ff.Digest {
		s.broken = fmt.Errorf("%w: reload record digest mismatch", ErrTrustStoreCorrupt)
		return
	}
	fresh := make(map[Key]Record, len(ff.Records))
	for _, r := range ff.Records {
		if err := validateRecord(r); err != nil {
			s.broken = fmt.Errorf("%w: reload: %v", ErrTrustStoreCorrupt, err)
			return
		}
		fresh[Key{ServerID: r.ServerID, ToolName: r.ToolName}] = r
	}
	s.records = fresh
}

// EnrollOpts configures explicit trust enrollment.
type EnrollOpts struct {
	ServerID       string
	ToolName       string
	Fingerprint    string
	ProfileVersion string
	PolicyVersion  string
	Note           string
	// Replace must be explicitly true to overwrite an existing TRUSTED binding with a
	// different fingerprint. Silent overwrite is refused.
	Replace bool
	Now     time.Time
}

// Enroll explicitly trusts a tool definition. It never enrolls an invalid fingerprint.
func (s *Store) Enroll(opts EnrollOpts) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return Record{}, s.broken
	}
	if strings.TrimSpace(opts.ServerID) == "" || strings.TrimSpace(opts.ToolName) == "" {
		return Record{}, errors.New("server_id and tool_name are required")
	}
	fp := strings.ToLower(strings.TrimSpace(opts.Fingerprint))
	if len(fp) != 64 || !isHex(fp) {
		return Record{}, errors.New("fingerprint must be 64 lowercase hex characters")
	}
	profile := opts.ProfileVersion
	if profile == "" {
		profile = fingerprint.ProfileVersion
	}
	if profile != fingerprint.ProfileVersion {
		return Record{}, fmt.Errorf("unsupported fingerprint profile %q", profile)
	}

	key := Key{ServerID: opts.ServerID, ToolName: opts.ToolName}
	if existing, ok := s.records[key]; ok {
		if existing.State == StateTrusted && existing.Fingerprint != fp && !opts.Replace {
			return Record{}, fmt.Errorf("tool %s already trusted with a different fingerprint; explicit --replace required", key)
		}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec := Record{
		ServerID:       opts.ServerID,
		ToolName:       opts.ToolName,
		Fingerprint:    fp,
		ProfileVersion: profile,
		PolicyVersion:  opts.PolicyVersion,
		State:          StateTrusted,
		TrustedAtUTC:   now.UTC().Format(time.RFC3339Nano),
		Source:         "explicit-administrative-enrollment",
		Note:           opts.Note,
	}
	s.records[key] = rec
	return rec, nil
}

// Revoke withdraws trust. Revoking an unknown tool records an explicit revocation so a
// later discovery cannot silently re-authorize it.
func (s *Store) Revoke(serverID, toolName, note string, now time.Time) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return Record{}, s.broken
	}
	if strings.TrimSpace(serverID) == "" || strings.TrimSpace(toolName) == "" {
		return Record{}, errors.New("server_id and tool_name are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rec := Record{
		ServerID:       serverID,
		ToolName:       toolName,
		Fingerprint:    "",
		ProfileVersion: fingerprint.ProfileVersion,
		State:          StateRevoked,
		TrustedAtUTC:   now.UTC().Format(time.RFC3339Nano),
		Source:         "explicit-administrative-revocation",
		Note:           note,
	}
	s.records[Key{ServerID: serverID, ToolName: toolName}] = rec
	return rec, nil
}

// MarkDiscovered records a non-authoritative discovery observation. It never upgrades
// an existing TRUSTED, REVOKED, or CHANGED record's trust.
func (s *Store) MarkDiscovered(serverID, toolName, observedFingerprint, policyVersion string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return
	}
	key := Key{ServerID: serverID, ToolName: toolName}
	if _, exists := s.records[key]; exists {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.records[key] = Record{
		ServerID:       serverID,
		ToolName:       toolName,
		Fingerprint:    observedFingerprint,
		ProfileVersion: fingerprint.ProfileVersion,
		PolicyVersion:  policyVersion,
		State:          StateDiscovered,
		TrustedAtUTC:   now.UTC().Format(time.RFC3339Nano),
		Source:         "discovery-observation-not-trust",
	}
}

// List returns a deterministic copy of all trust records.
func (s *Store) List() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ServerID != out[j].ServerID {
			return out[i].ServerID < out[j].ServerID
		}
		return out[i].ToolName < out[j].ToolName
	})
	return out
}

// Broken reports whether the store failed its integrity check.
func (s *Store) Broken() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.broken
}

// Save atomically persists the trust store: write temp file, fsync, rename.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken != nil {
		return s.broken
	}
	records := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		records = append(records, r)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].ServerID != records[j].ServerID {
			return records[i].ServerID < records[j].ServerID
		}
		return records[i].ToolName < records[j].ToolName
	})
	digest, err := digestRecords(records)
	if err != nil {
		return err
	}
	ff := fileFormat{SchemaVersion: StoreSchemaVersion, Records: records, Digest: digest}
	payload, err := json.MarshalIndent(ff, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create trust store directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".trust-*.tmp")
	if err != nil {
		return fmt.Errorf("create trust store temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod trust store temp file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write trust store temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync trust store temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close trust store temp file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("atomic rename trust store: %w", err)
	}
	if info, statErr := os.Stat(s.path); statErr == nil {
		s.modTime, s.size = info.ModTime(), info.Size()
		s.fileExisted = true
	}
	return nil
}

func isHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
