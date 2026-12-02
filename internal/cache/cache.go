// Package cache implements a bounded, integrity-protected registry metadata cache.
//
// Cache records distinguish verified responses, registry outages, missing packages
// and incomplete metadata. Negative records expire quickly and are never reused as
// stale authorization evidence. A corrupt record is never treated as a cache hit:
// callers must re-fetch or fail closed.
package cache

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

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
)

// Outcomes stored in a cache record.
const (
	OutcomeVerifiedResponse    = "VERIFIED_RESPONSE"
	OutcomePackageNotFound     = "PACKAGE_NOT_FOUND"
	OutcomeRegistryUnavailable = "REGISTRY_UNAVAILABLE"
	OutcomeMetadataIncomplete  = "METADATA_INCOMPLETE"
)

// Entry states returned by Get.
const (
	StateFresh   = "FRESH"
	StateStale   = "STALE"
	StateExpired = "EXPIRED"
	StateMissing = "MISSING"
	StateCorrupt = "CORRUPT"
)

// Key identifies one exact cache lookup.
type Key struct {
	Ecosystem  string `json:"ecosystem"`
	RegistryID string `json:"registry_id"`
	Name       string `json:"name"`
	Version    string `json:"version"`
}

// String is the canonical key used for hashing.
func (k Key) String() string {
	return strings.ToLower(k.Ecosystem) + "|" + strings.ToLower(k.RegistryID) + "|" + k.Name + "|" + k.Version
}

// Entry is one persisted cache record.
type Entry struct {
	SchemaVersion    int             `json:"schema_version"`
	Key              Key             `json:"key"`
	Outcome          string          `json:"outcome"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
	FetchedAtUTC     string          `json:"fetched_at_utc"`
	ExpiresAtUTC     string          `json:"expires_at_utc"`
	HardExpiresAtUTC string          `json:"hard_expires_at_utc"`
	EntryDigest      string          `json:"entry_digest"`
}

// Options bounds the cache.
type Options struct {
	TTL           time.Duration
	NegativeTTL   time.Duration
	StaleWindow   time.Duration
	MaxEntries    int
	MaxEntryBytes int64
	Now           func() time.Time
}

func (o Options) withDefaults() Options {
	if o.TTL <= 0 {
		o.TTL = 15 * time.Minute
	}
	if o.NegativeTTL <= 0 {
		o.NegativeTTL = 5 * time.Minute
	}
	if o.StaleWindow < 0 {
		o.StaleWindow = 0
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = 1000
	}
	if o.MaxEntryBytes <= 0 {
		o.MaxEntryBytes = 1 << 20
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	return o
}

// Cache is a filesystem-backed metadata cache.
type Cache struct {
	mu   sync.Mutex
	dir  string
	opts Options
}

// Open creates or opens a cache directory with owner-only permissions.
func Open(dir string, opts Options) (*Cache, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("cache directory is required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("create cache directory: %w", err)
	}
	return &Cache{dir: abs, opts: opts.withDefaults()}, nil
}

// Root returns the absolute cache directory.
func (c *Cache) Root() string { return c.dir }

func (c *Cache) pathFor(k Key) string {
	sum := sha256.Sum256([]byte(k.String()))
	return filepath.Join(c.dir, hex.EncodeToString(sum[:])+".json")
}

func computeEntryDigest(e Entry) (string, error) {
	payload := map[string]any{
		"schema_version":      e.SchemaVersion,
		"key":                 e.Key,
		"outcome":             e.Outcome,
		"metadata":            e.Metadata,
		"fetched_at_utc":      e.FetchedAtUTC,
		"expires_at_utc":      e.ExpiresAtUTC,
		"hard_expires_at_utc": e.HardExpiresAtUTC,
	}
	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Put writes a cache entry atomically. Timestamps are assigned from options.
func (c *Cache) Put(e Entry) error {
	if strings.TrimSpace(e.Key.Ecosystem) == "" || strings.TrimSpace(e.Key.Name) == "" {
		return errors.New("cache entry requires ecosystem and name")
	}
	switch e.Outcome {
	case OutcomeVerifiedResponse, OutcomePackageNotFound, OutcomeRegistryUnavailable, OutcomeMetadataIncomplete:
	default:
		return fmt.Errorf("invalid cache outcome %q", e.Outcome)
	}
	if len(e.Metadata) > int(c.opts.MaxEntryBytes) {
		return fmt.Errorf("cache metadata exceeds %d bytes", c.opts.MaxEntryBytes)
	}
	now := c.opts.Now().UTC()
	ttl := c.opts.TTL
	hard := now.Add(ttl + c.opts.StaleWindow)
	if e.Outcome != OutcomeVerifiedResponse {
		ttl = c.opts.NegativeTTL
		hard = now.Add(ttl)
	}
	e.SchemaVersion = 1
	if e.FetchedAtUTC == "" {
		e.FetchedAtUTC = now.Format(time.RFC3339Nano)
	}
	if e.ExpiresAtUTC == "" {
		e.ExpiresAtUTC = now.Add(ttl).Format(time.RFC3339Nano)
	}
	if e.HardExpiresAtUTC == "" {
		e.HardExpiresAtUTC = hard.Format(time.RFC3339Nano)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.evictLocked(); err != nil {
		return err
	}
	digest, err := computeEntryDigest(e)
	if err != nil {
		return err
	}
	e.EntryDigest = digest
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := c.dir
	tmp, err := os.CreateTemp(dir, ".cache-*")
	if err != nil {
		return fmt.Errorf("create temp cache entry: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpName, c.pathFor(e.Key))
}

// Get returns the entry and its state. Corrupt or mismatched records are never hits.
func (c *Cache) Get(k Key) (Entry, string) {
	p := c.pathFor(k)
	info, err := os.Stat(p)
	if err != nil {
		return Entry{}, StateMissing
	}
	if info.Size() > c.opts.MaxEntryBytes {
		return Entry{}, StateCorrupt
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return Entry{}, StateCorrupt
	}
	if err := config.ValidateJSONStrict(data, 16); err != nil {
		return Entry{}, StateCorrupt
	}
	var e Entry
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Entry{}, StateCorrupt
	}
	want, err := computeEntryDigest(e)
	if err != nil || want != e.EntryDigest {
		return Entry{}, StateCorrupt
	}
	if e.Key != k {
		return Entry{}, StateCorrupt
	}
	if e.SchemaVersion != 1 {
		return Entry{}, StateCorrupt
	}
	now := c.opts.Now().UTC()
	expires, err := time.Parse(time.RFC3339Nano, e.ExpiresAtUTC)
	if err != nil {
		return Entry{}, StateCorrupt
	}
	hard, err := time.Parse(time.RFC3339Nano, e.HardExpiresAtUTC)
	if err != nil {
		return Entry{}, StateCorrupt
	}
	switch {
	case now.Before(expires):
		return e, StateFresh
	case now.Before(hard) && e.Outcome == OutcomeVerifiedResponse:
		return e, StateStale
	default:
		return e, StateExpired
	}
}

// Stats summarizes the cache directory.
type Stats struct {
	Entries    int    `json:"entries"`
	Bytes      int64  `json:"bytes"`
	Corrupt    int    `json:"corrupt"`
	MaxEntries int    `json:"max_entries"`
	Root       string `json:"root"`
}

// Stats scans the cache directory.
func (c *Cache) Stats() Stats {
	s := Stats{Root: c.dir, MaxEntries: c.opts.MaxEntries}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return s
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		s.Entries++
		if info, err := de.Info(); err == nil {
			s.Bytes += info.Size()
		}
	}
	return s
}

// VerifyResult reports cache integrity.
type VerifyResult struct {
	Valid   bool     `json:"valid"`
	Checked int      `json:"checked"`
	Invalid []string `json:"invalid,omitempty"`
}

// Verify checks every record's digest and key binding.
func (c *Cache) Verify() (VerifyResult, error) {
	res := VerifyResult{Valid: true}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return res, err
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		res.Checked++
		p := filepath.Join(c.dir, de.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			res.Invalid = append(res.Invalid, de.Name()+": unreadable")
			continue
		}
		var e Entry
		if err := json.Unmarshal(data, &e); err != nil {
			res.Invalid = append(res.Invalid, de.Name()+": malformed")
			continue
		}
		want, err := computeEntryDigest(e)
		if err != nil || want != e.EntryDigest {
			res.Invalid = append(res.Invalid, de.Name()+": digest mismatch")
			continue
		}
		if c.pathFor(e.Key) != p {
			res.Invalid = append(res.Invalid, de.Name()+": key/path mismatch")
		}
	}
	if len(res.Invalid) > 0 {
		res.Valid = false
	}
	return res, nil
}

func (c *Cache) evictLocked() error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	type victim struct {
		path    string
		expires time.Time
	}
	var victims []victim
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		p := filepath.Join(c.dir, de.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var e Entry
		if err := json.Unmarshal(data, &e); err != nil {
			continue
		}
		exp, _ := time.Parse(time.RFC3339Nano, e.ExpiresAtUTC)
		victims = append(victims, victim{path: p, expires: exp})
	}
	if len(victims) < c.opts.MaxEntries {
		return nil
	}
	sort.Slice(victims, func(i, j int) bool { return victims[i].expires.Before(victims[j].expires) })
	for i := 0; i <= len(victims)-c.opts.MaxEntries; i++ {
		if err := os.Remove(victims[i].path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
