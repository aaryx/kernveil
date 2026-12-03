// Package catalog maintains a bounded, immutable-generation MCP tool catalog.
//
// Contract:
//   - Publishing is all-or-nothing: a rejected or incomplete refresh never replaces
//     the last authoritative snapshot.
//   - Snapshots are immutable after publication; readers receive a consistent view
//     and never observe a partially refreshed catalog.
//   - Catalog membership is NOT authorization. Discovery only records what an upstream
//     server advertises and produces a deterministic fingerprint for trust binding.
//   - Duplicate tool names within one server are rejected fail-closed because the
//     upstream would otherwise control which definition is shadowed.
package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kernveil/kernveil/internal/fingerprint"
)

// Errors returned by Publish.
var (
	ErrTooManyTools    = errors.New("catalog exceeds max_tools")
	ErrSchemaTooLarge  = errors.New("tool schema exceeds max_schema_bytes")
	ErrDescTooLarge    = errors.New("tool description exceeds max_description_bytes")
	ErrCatalogTooLarge = errors.New("catalog exceeds max_total_bytes")
	ErrDuplicateTool   = errors.New("duplicate tool name for server")
	ErrInvalidTool     = errors.New("invalid tool definition")
)

// Limits bounds catalog resource consumption.
type Limits struct {
	MaxTools            int
	MaxSchemaBytes      int
	MaxDescriptionBytes int
	MaxTotalBytes       int64
	MaxPages            int
}

// DefaultLimits returns conservative catalog bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxTools:            512,
		MaxSchemaBytes:      64 << 10,
		MaxDescriptionBytes: 8 << 10,
		MaxTotalBytes:       8 << 20,
		MaxPages:            16,
	}
}

// Normalized returns limits with zero fields replaced by defaults.
func (l Limits) Normalized() Limits {
	d := DefaultLimits()
	if l.MaxTools <= 0 {
		l.MaxTools = d.MaxTools
	}
	if l.MaxSchemaBytes <= 0 {
		l.MaxSchemaBytes = d.MaxSchemaBytes
	}
	if l.MaxDescriptionBytes <= 0 {
		l.MaxDescriptionBytes = d.MaxDescriptionBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxPages <= 0 {
		l.MaxPages = d.MaxPages
	}
	return l
}

// ToolDef is an upstream-advertised tool definition.
type ToolDef struct {
	Name         string
	Description  string
	InputSchema  json.RawMessage
	OutputSchema json.RawMessage
	Annotations  json.RawMessage
}

// Entry is one immutable catalog row.
type Entry struct {
	ServerID        string          `json:"server_id"`
	Name            string          `json:"name"`
	Description     string          `json:"description,omitempty"`
	Fingerprint     string          `json:"fingerprint"`
	ProfileVersion  string          `json:"fingerprint_profile"`
	InputSchema     json.RawMessage `json:"input_schema,omitempty"`
	OutputSchema    json.RawMessage `json:"output_schema,omitempty"`
	Annotations     json.RawMessage `json:"annotations,omitempty"`
	Generation      uint64          `json:"generation"`
	ProtocolVersion string          `json:"protocol_version,omitempty"`
	DiscoveredAtUTC time.Time       `json:"discovered_at_utc"`
}

// Key identifies a tool within a configured server identity.
type Key struct {
	ServerID string
	Name     string
}

func (k Key) String() string { return k.ServerID + "/" + k.Name }

// Snapshot is an immutable catalog generation.
type Snapshot struct {
	Generation uint64  `json:"generation"`
	Complete   bool    `json:"complete"`
	Stale      bool    `json:"stale,omitempty"`
	Entries    []Entry `json:"entries"`

	index map[Key]int
}

// Get returns the entry for a scoped tool name.
func (s Snapshot) Get(serverID, name string) (Entry, bool) {
	if s.index == nil {
		return Entry{}, false
	}
	i, ok := s.index[Key{ServerID: serverID, Name: name}]
	if !ok {
		return Entry{}, false
	}
	return s.Entries[i], true
}

// Len returns the number of entries in the snapshot.
func (s Snapshot) Len() int { return len(s.Entries) }

// Store holds the current authoritative snapshot with an immutable publish model.
type Store struct {
	mu      sync.RWMutex
	limits  Limits
	gen     uint64
	current Snapshot
}

// NewStore creates an empty catalog with normalized limits.
func NewStore(limits Limits) *Store {
	return &Store{
		limits: limits.Normalized(),
		current: Snapshot{
			Generation: 0,
			Complete:   false,
			Entries:    nil,
			index:      nil,
		},
	}
}

// Limits returns the effective normalized limits.
func (s *Store) Limits() Limits {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.limits
}

// Snapshot returns the current immutable snapshot.
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

// MarkStale marks the current snapshot stale (e.g. upon notifications/tools/list_changed)
// so fail-closed callers require an explicit tools/list refresh before trusting cached bindings,
// while preserving Entries for subsequent drift comparison.
func (s *Store) MarkStale() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current.Stale = true
	return s.current
}

// Publish validates and atomically installs a new catalog generation.
// On any error the previous snapshot is retained unchanged. A failed publish never
// authorizes anything; it only preserves the last known-good catalog.
func (s *Store) Publish(serverID, protocolVersion string, defs []ToolDef, complete bool, now time.Time) (Snapshot, error) {
	if strings.TrimSpace(serverID) == "" {
		return Snapshot{}, fmt.Errorf("%w: server_id is required", ErrInvalidTool)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(defs) > s.limits.MaxTools {
		return s.current, fmt.Errorf("%w: %d > %d", ErrTooManyTools, len(defs), s.limits.MaxTools)
	}

	seen := make(map[string]struct{}, len(defs))
	entries := make([]Entry, 0, len(defs))
	var total int64 = 0

	for _, def := range defs {
		name := strings.TrimSpace(def.Name)
		if name == "" {
			return s.current, fmt.Errorf("%w: tool name is required", ErrInvalidTool)
		}
		if _, dup := seen[name]; dup {
			return s.current, fmt.Errorf("%w: %q on server %q", ErrDuplicateTool, name, serverID)
		}
		seen[name] = struct{}{}
		if len(def.InputSchema) > s.limits.MaxSchemaBytes {
			return s.current, fmt.Errorf("%w: tool %q", ErrSchemaTooLarge, name)
		}
		if len(def.Description) > s.limits.MaxDescriptionBytes {
			return s.current, fmt.Errorf("%w: tool %q", ErrDescTooLarge, name)
		}

		defID := fingerprint.Definition{
			ServerID:     serverID,
			Name:         name,
			Description:  def.Description,
			InputSchema:  def.InputSchema,
			OutputSchema: def.OutputSchema,
			Annotations:  def.Annotations,
		}
		fp, err := fingerprint.Compute(defID)
		if err != nil {
			return s.current, fmt.Errorf("%w: tool %q: %v", ErrInvalidTool, name, err)
		}

		total += int64(len(def.InputSchema) + len(def.OutputSchema) + len(def.Annotations) + len(def.Description))
		if total > s.limits.MaxTotalBytes {
			return s.current, ErrCatalogTooLarge
		}

		entries = append(entries, Entry{
			ServerID:        serverID,
			Name:            name,
			Description:     def.Description,
			Fingerprint:     fp,
			ProfileVersion:  fingerprint.ProfileVersion,
			InputSchema:     append(json.RawMessage(nil), def.InputSchema...),
			OutputSchema:    append(json.RawMessage(nil), def.OutputSchema...),
			Annotations:     append(json.RawMessage(nil), def.Annotations...),
			Generation:      s.gen + 1,
			ProtocolVersion: protocolVersion,
			DiscoveredAtUTC: now.UTC(),
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ServerID != entries[j].ServerID {
			return entries[i].ServerID < entries[j].ServerID
		}
		return entries[i].Name < entries[j].Name
	})

	index := make(map[Key]int, len(entries))
	for i, e := range entries {
		index[Key{ServerID: e.ServerID, Name: e.Name}] = i
	}

	s.gen++
	s.current = Snapshot{
		Generation: s.gen,
		Complete:   complete,
		Entries:    entries,
		index:      index,
	}
	return s.current, nil
}

// ToolListPage is one decoded tools/list result page.
type ToolListPage struct {
	Tools      []ToolDef
	NextCursor string
}

// DecodeToolsListResult decodes a tools/list result with strict structural checks.
// Unknown per-tool members are retained by fingerprinting via the raw object when
// they matter; here they are ignored because the catalog stores only advertised
// protocol fields, and the fingerprint is computed from those same bounded fields.
func DecodeToolsListResult(raw json.RawMessage, maxTools int) (ToolListPage, error) {
	if len(raw) == 0 {
		return ToolListPage{}, fmt.Errorf("%w: empty tools/list result", ErrInvalidTool)
	}
	var payload struct {
		Tools []struct {
			Name         string          `json:"name"`
			Description  string          `json:"description"`
			InputSchema  json.RawMessage `json:"inputSchema"`
			OutputSchema json.RawMessage `json:"outputSchema"`
			Annotations  json.RawMessage `json:"annotations"`
		} `json:"tools"`
		NextCursor string `json:"nextCursor"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ToolListPage{}, fmt.Errorf("%w: %v", ErrInvalidTool, err)
	}
	if maxTools > 0 && len(payload.Tools) > maxTools {
		return ToolListPage{}, fmt.Errorf("%w: page has %d tools", ErrTooManyTools, len(payload.Tools))
	}
	page := ToolListPage{NextCursor: strings.TrimSpace(payload.NextCursor)}
	for _, t := range payload.Tools {
		page.Tools = append(page.Tools, ToolDef{
			Name:         t.Name,
			Description:  t.Description,
			InputSchema:  append(json.RawMessage(nil), t.InputSchema...),
			OutputSchema: append(json.RawMessage(nil), t.OutputSchema...),
			Annotations:  append(json.RawMessage(nil), t.Annotations...),
		})
	}
	return page, nil
}
