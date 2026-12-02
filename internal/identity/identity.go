// Package identity provides scoped tool identity, canonical JSON serialization,
// deterministic schema fingerprinting, and mid-session metadata drift detection.
package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ToolID scopes a tool by its upstream server identity and declared tool name.
type ToolID struct {
	ServerID string `json:"server_id"`
	Name     string `json:"name"`
}

// String returns the scoped identifier "<server_id>/<name>".
func (t ToolID) String() string {
	return t.ServerID + "/" + t.Name
}

// Valid reports whether both ServerID and Name are non-empty.
func (t ToolID) Valid() bool {
	return strings.TrimSpace(t.ServerID) != "" && strings.TrimSpace(t.Name) != ""
}

// ToolMetadata describes an upstream MCP tool declaration.
// Annotations and descriptions are recorded for evidence/fingerprinting only and never grant authorization.
type ToolMetadata struct {
	ServerID    string          `json:"server_id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// ToolRecord stores a pinned tool fingerprint and drift state within a session.
type ToolRecord struct {
	ID            ToolID    `json:"id"`
	Fingerprint   string    `json:"fingerprint"`
	FirstSeenUTC  time.Time `json:"first_seen_utc"`
	LastSeenUTC   time.Time `json:"last_seen_utc"`
	DriftDetected bool      `json:"drift_detected"`
	DriftCount    int       `json:"drift_count"`
}

// FingerprintTool computes a deterministic SHA-256 fingerprint over canonicalized
// (server_id, name, description, inputSchema, annotations).
// Note: an unchanged fingerprint never proves the upstream server implementation is unchanged.
func FingerprintTool(meta ToolMetadata) (string, error) {
	id := ToolID{ServerID: meta.ServerID, Name: meta.Name}
	if !id.Valid() {
		return "", errors.New("tool server_id and name are required for fingerprinting")
	}
	schemaVal := any(map[string]any{})
	if len(bytes.TrimSpace(meta.InputSchema)) > 0 {
		v, err := decodeStrictValue(meta.InputSchema)
		if err != nil {
			return "", fmt.Errorf("invalid tool inputSchema: %w", err)
		}
		schemaVal = v
	}
	var annVal any
	if len(bytes.TrimSpace(meta.Annotations)) > 0 {
		v, err := decodeStrictValue(meta.Annotations)
		if err != nil {
			return "", fmt.Errorf("invalid tool annotations: %w", err)
		}
		annVal = v
	}
	payload := map[string]any{
		"server_id":    meta.ServerID,
		"name":         meta.Name,
		"description":  meta.Description,
		"input_schema": schemaVal,
		"annotations":  annVal,
	}
	canon, err := MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

func decodeStrictValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// MarshalCanonical serializes a Go/JSON value deterministically with sorted map keys
// and zero extraneous whitespace.
func MarshalCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	case json.Number:
		buf.WriteString(x.String())
	case int:
		b, _ := json.Marshal(x)
		buf.Write(b)
	case int64:
		b, _ := json.Marshal(x)
		buf.Write(b)
	case uint64:
		b, _ := json.Marshal(x)
		buf.Write(b)
	case float64:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case map[string]string:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		// Normalize arbitrary structs via JSON roundtrip with UseNumber.
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		decoded, err := decodeStrictValue(raw)
		if err != nil {
			return err
		}
		return writeCanonical(buf, decoded)
	}
	return nil
}

// Registry tracks discovered tools per session and detects fingerprint drift.
type Registry struct {
	mu      sync.RWMutex
	records map[ToolID]ToolRecord
}

// NewRegistry creates an empty thread-safe tool identity registry.
func NewRegistry() *Registry {
	return &Registry{
		records: make(map[ToolID]ToolRecord),
	}
}

// Observe registers or updates a tool fingerprint and returns (record, drifted, error).
func (r *Registry) Observe(meta ToolMetadata, now time.Time) (ToolRecord, bool, error) {
	fp, err := FingerprintTool(meta)
	if err != nil {
		return ToolRecord{}, false, err
	}
	id := ToolID{ServerID: meta.ServerID, Name: meta.Name}
	ts := now.UTC()

	r.mu.Lock()
	defer r.mu.Unlock()

	existing, exists := r.records[id]
	if !exists {
		rec := ToolRecord{
			ID:           id,
			Fingerprint:  fp,
			FirstSeenUTC: ts,
			LastSeenUTC:  ts,
		}
		r.records[id] = rec
		return rec, false, nil
	}

	drifted := existing.Fingerprint != fp
	if drifted {
		existing.DriftDetected = true
		existing.DriftCount++
		existing.Fingerprint = fp
	}
	existing.LastSeenUTC = ts
	r.records[id] = existing
	return existing, drifted, nil
}

// Get returns a snapshot of a tool record if discovered in the current session.
func (r *Registry) Get(id ToolID) (ToolRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.records[id]
	return rec, ok
}
