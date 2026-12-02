// Package fingerprint computes versioned, deterministic cryptographic fingerprints for
// security-relevant MCP tool definitions.
//
// Canonicalization profile "kernveil-tool-fingerprint-v1":
//   - Object members are ordered by byte-wise ascending key order.
//   - No insignificant whitespace; strings use Go encoding/json escaping.
//   - Arrays preserve their original order (MCP schema arrays are order-sensitive).
//   - Numbers are preserved exactly as written in the source JSON token. Numeric
//     spellings such as 1, 1.0 and 1e0 are therefore NOT treated as equivalent.
//     This is deliberate: a narrower profile is documented rather than claiming
//     RFC 8785 compliance.
//   - Absent and null members are distinguished by explicit presence flags so that
//     dropping or adding a field always changes the fingerprint.
//   - Tool names are bound to the configured server identity.
//
// A stable fingerprint never proves that the upstream tool implementation is
// unchanged or trustworthy; it only proves the advertised definition is unchanged
// under this profile.
package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/kernveil/kernveil/internal/identity"
)

const (
	// ProfileVersion identifies the canonicalization and input-selection profile.
	ProfileVersion = "kernveil-tool-fingerprint-v1"

	// MaxDefinitionBytes bounds the total raw definition size accepted for hashing.
	MaxDefinitionBytes = 1 << 20
	// MaxMembers bounds the number of top-level fields considered per definition.
	MaxMembers = 32
)

// Definition is the security-relevant tool definition input.
// Fields are raw JSON so that unsupported or unknown metadata can still be bound
// into the fingerprint rather than silently discarded.
type Definition struct {
	ServerID     string
	Name         string
	Description  string
	InputSchema  json.RawMessage
	OutputSchema json.RawMessage
	Annotations  json.RawMessage
	Extra        map[string]json.RawMessage
}

// ErrInvalidDefinition indicates a definition that cannot be fingerprinted safely.
var ErrInvalidDefinition = errors.New("invalid tool definition for fingerprinting")

// Compute returns the lowercase hex SHA-256 fingerprint and its profile version.
func Compute(def Definition) (string, error) {
	payload, err := CanonicalPayload(def)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalPayload builds the exact canonical byte sequence that is hashed.
// Exported so tests and audit tooling can assert on the precise input.
func CanonicalPayload(def Definition) ([]byte, error) {
	if !utf8.ValidString(def.ServerID) || !utf8.ValidString(def.Name) {
		return nil, fmt.Errorf("%w: server_id and name must be valid UTF-8", ErrInvalidDefinition)
	}
	serverID := strings.TrimSpace(def.ServerID)
	name := strings.TrimSpace(def.Name)
	if serverID == "" || name == "" {
		return nil, fmt.Errorf("%w: server_id and name are required", ErrInvalidDefinition)
	}
	if !utf8.ValidString(def.Description) {
		return nil, fmt.Errorf("%w: description must be valid UTF-8", ErrInvalidDefinition)
	}
	if len(def.Extra) > MaxMembers {
		return nil, fmt.Errorf("%w: too many extra members (%d > %d)", ErrInvalidDefinition, len(def.Extra), MaxMembers)
	}

	total := len(def.InputSchema) + len(def.OutputSchema) + len(def.Annotations) + len(def.Description)
	if total > MaxDefinitionBytes {
		return nil, fmt.Errorf("%w: definition exceeds %d bytes", ErrInvalidDefinition, MaxDefinitionBytes)
	}

	inSchema, hasIn, err := normalizeSchema("input_schema", def.InputSchema)
	if err != nil {
		return nil, err
	}
	outSchema, hasOut, err := normalizeSchema("output_schema", def.OutputSchema)
	if err != nil {
		return nil, err
	}
	ann, hasAnn, err := normalizeSchema("annotations", def.Annotations)
	if err != nil {
		return nil, err
	}

	extra := make(map[string]any, len(def.Extra))
	for k, raw := range def.Extra {
		if strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("%w: empty extra member name", ErrInvalidDefinition)
		}
		v, err := decodeStrict(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: extra member %q: %v", ErrInvalidDefinition, k, err)
		}
		extra[k] = v
	}

	payload := map[string]any{
		"profile_version":       ProfileVersion,
		"server_id":             serverID,
		"name":                  name,
		"description":           def.Description,
		"has_description":       def.Description != "",
		"input_schema":          inSchema,
		"has_input_schema":      hasIn,
		"output_schema":         outSchema,
		"has_output_schema":     hasOut,
		"annotations":           ann,
		"has_annotations":       hasAnn,
		"extra_members":         extra,
		"canonicalizer_version": 1,
	}
	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDefinition, err)
	}
	return canon, nil
}

// normalizeSchema validates a raw JSON member and returns its canonical value plus presence.
// Absent members normalize to nil with presence false; explicit null is preserved with presence true.
func normalizeSchema(field string, raw json.RawMessage) (any, bool, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, false, nil
	}
	v, err := decodeStrict(raw)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %s is not valid JSON: %v", ErrInvalidDefinition, field, err)
	}
	return v, true, nil
}

// decodeStrict decodes exactly one JSON value, rejecting trailing tokens and
// preserving number spellings with json.Number.
func decodeStrict(raw []byte) (any, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

// DefinitionFromMap builds a Definition from a decoded tool object, binding every
// unrecognized top-level member into Extra so no security-relevant field is dropped.
func DefinitionFromMap(serverID string, obj map[string]json.RawMessage) (Definition, error) {
	def := Definition{ServerID: serverID}
	known := map[string]bool{
		"name": true, "description": true, "inputSchema": true,
		"outputSchema": true, "annotations": true,
	}
	for k, raw := range obj {
		switch k {
		case "name":
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return Definition{}, fmt.Errorf("%w: name must be a string", ErrInvalidDefinition)
			}
			def.Name = s
		case "description":
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return Definition{}, fmt.Errorf("%w: description must be a string", ErrInvalidDefinition)
			}
			def.Description = s
		case "inputSchema":
			def.InputSchema = append(json.RawMessage(nil), raw...)
		case "outputSchema":
			def.OutputSchema = append(json.RawMessage(nil), raw...)
		case "annotations":
			def.Annotations = append(json.RawMessage(nil), raw...)
		default:
			if !known[k] {
				if def.Extra == nil {
					def.Extra = make(map[string]json.RawMessage)
				}
				def.Extra[k] = append(json.RawMessage(nil), raw...)
			}
		}
	}
	return def, nil
}
