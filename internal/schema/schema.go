// Package schema implements a deliberately narrow, bounded, fail-closed JSON Schema
// subset used to validate MCP tool arguments before authorized upstream dispatch.
//
// Design contract:
//   - Unsupported schema keywords are REJECTED, never silently ignored, because
//     ignoring a security-relevant constraint would widen authorization.
//   - No remote reference resolution: "$ref", "$dynamicRef" and friends are rejected.
//   - Recursion, property counts, enum sizes and total validation work are bounded.
//   - Schema validation is independent of authorization: a schema-valid argument is
//     never automatically authorized.
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	// ReasonUnsupportedKeyword indicates a schema keyword outside the supported subset.
	ReasonUnsupportedKeyword = "SCHEMA_UNSUPPORTED_KEYWORD"
	// ReasonInvalidSchema indicates a malformed or misuse of a supported schema.
	ReasonInvalidSchema = "SCHEMA_INVALID"
	// ReasonArgumentInvalid indicates an argument value violating the schema.
	ReasonArgumentInvalid = "ARGUMENT_SCHEMA_VIOLATION"

	// MaxSchemaBytes bounds raw schema size.
	MaxSchemaBytes = 64 << 10
	// MaxDepth bounds schema nesting.
	MaxDepth = 24
	// MaxProperties bounds properties per object schema.
	MaxProperties = 256
	// MaxEnumValues bounds enum cardinality.
	MaxEnumValues = 128
	// MaxValidationNodes bounds total validation work per argument document.
	MaxValidationNodes = 20000
	// MaxPatternLength bounds regex pattern source length.
	MaxPatternLength = 256
)

// ValidationError is a structured, stable-reason validation failure.
type ValidationError struct {
	Reason string `json:"reason"`
	Path   string `json:"path"`
	Detail string `json:"detail"`
}

func (e *ValidationError) Error() string {
	loc := e.Path
	if loc == "" {
		loc = "$"
	}
	return fmt.Sprintf("%s at %s: %s", e.Reason, loc, e.Detail)
}

// ErrNilValidator indicates use of an uninitialized validator.
var ErrNilValidator = errors.New("nil schema validator")

var supportedKeywords = map[string]bool{
	"type": true, "properties": true, "required": true,
	"additionalProperties": true, "items": true, "enum": true,
	"minimum": true, "maximum": true, "exclusiveMinimum": true, "exclusiveMaximum": true,
	"minLength": true, "maxLength": true, "minItems": true, "maxItems": true,
	"pattern": true,
	// Documentation-only keywords that carry no constraint semantics.
	"description": true, "title": true, "$schema": true, "default": true, "examples": true,
}

// Validator is a compiled schema node.
type Validator struct {
	root *node
}

type node struct {
	types       map[string]bool
	properties  map[string]*node
	required    []string
	closed      bool
	items       *node
	enum        []any
	min, max    *float64
	exMin       *float64
	exMax       *float64
	minLen      int
	maxLen      int
	minItems    int
	maxItems    int
	pattern     *regexp.Regexp
	hasNumRange bool
}

// Compile parses and validates a schema document, rejecting unsupported keywords.
// An empty schema compiles to an accept-all validator.
func Compile(raw json.RawMessage) (*Validator, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return &Validator{root: &node{}}, nil
	}
	if len(trimmed) > MaxSchemaBytes {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: "$", Detail: fmt.Sprintf("schema exceeds %d bytes", MaxSchemaBytes)}
	}
	if !utf8.Valid(trimmed) {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: "$", Detail: "schema is not valid UTF-8"}
	}
	v, err := decodeStrict(trimmed)
	if err != nil {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: "$", Detail: "schema is not valid JSON"}
	}
	n, err := compileNode(v, "$", 0)
	if err != nil {
		return nil, err
	}
	return &Validator{root: n}, nil
}

func compileNode(v any, path string, depth int) (*node, error) {
	if depth > MaxDepth {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "maximum schema depth exceeded"}
	}
	obj, ok := v.(map[string]any)
	if !ok {
		if b, isBool := v.(bool); isBool {
			if b {
				return &node{}, nil
			}
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "false schema rejects all values"}
		}
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "schema node must be an object"}
	}

	for k := range obj {
		if !supportedKeywords[k] {
			return nil, &ValidationError{
				Reason: ReasonUnsupportedKeyword,
				Path:   path,
				Detail: fmt.Sprintf("keyword %q is outside the supported KERNVEIL schema subset", k),
			}
		}
	}

	n := &node{}
	if tRaw, ok := obj["type"]; ok {
		types, err := parseTypes(tRaw, path)
		if err != nil {
			return nil, err
		}
		n.types = types
	}
	if propsRaw, ok := obj["properties"]; ok {
		props, ok := propsRaw.(map[string]any)
		if !ok {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "properties must be an object"}
		}
		if len(props) > MaxProperties {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: fmt.Sprintf("too many properties (%d > %d)", len(props), MaxProperties)}
		}
		n.properties = make(map[string]*node, len(props))
		for name, sub := range props {
			cn, err := compileNode(sub, path+".properties."+name, depth+1)
			if err != nil {
				return nil, err
			}
			n.properties[name] = cn
		}
	}
	if reqRaw, ok := obj["required"]; ok {
		arr, ok := reqRaw.([]any)
		if !ok {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "required must be an array of strings"}
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "required entries must be non-empty strings"}
			}
			n.required = append(n.required, s)
		}
	}
	if apRaw, ok := obj["additionalProperties"]; ok {
		closed, ok := apRaw.(bool)
		if !ok {
			return nil, &ValidationError{Reason: ReasonUnsupportedKeyword, Path: path, Detail: "additionalProperties must be boolean; subschemas are unsupported"}
		}
		n.closed = !closed
	}
	if itemsRaw, ok := obj["items"]; ok {
		if arr, isArr := itemsRaw.([]any); isArr {
			_ = arr
			return nil, &ValidationError{Reason: ReasonUnsupportedKeyword, Path: path, Detail: "tuple-form items is unsupported"}
		}
		cn, err := compileNode(itemsRaw, path+".items", depth+1)
		if err != nil {
			return nil, err
		}
		n.items = cn
	}
	if enumRaw, ok := obj["enum"]; ok {
		arr, ok := enumRaw.([]any)
		if !ok || len(arr) == 0 {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "enum must be a non-empty array"}
		}
		if len(arr) > MaxEnumValues {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: fmt.Sprintf("enum exceeds %d values", MaxEnumValues)}
		}
		n.enum = arr
	}
	var err error
	if n.min, err = optNumber(obj["minimum"], path, "minimum"); err != nil {
		return nil, err
	}
	if n.max, err = optNumber(obj["maximum"], path, "maximum"); err != nil {
		return nil, err
	}
	if n.exMin, err = optNumber(obj["exclusiveMinimum"], path, "exclusiveMinimum"); err != nil {
		return nil, err
	}
	if n.exMax, err = optNumber(obj["exclusiveMaximum"], path, "exclusiveMaximum"); err != nil {
		return nil, err
	}
	if n.min != nil || n.max != nil || n.exMin != nil || n.exMax != nil {
		n.hasNumRange = true
	}
	if n.minLen, err = optCount(obj["minLength"], path, "minLength"); err != nil {
		return nil, err
	}
	if n.maxLen, err = optCount(obj["maxLength"], path, "maxLength"); err != nil {
		return nil, err
	}
	if n.maxLen != 0 && n.maxLen < n.minLen {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "maxLength is below minLength"}
	}
	if n.minItems, err = optCount(obj["minItems"], path, "minItems"); err != nil {
		return nil, err
	}
	if n.maxItems, err = optCount(obj["maxItems"], path, "maxItems"); err != nil {
		return nil, err
	}
	if n.maxItems != 0 && n.maxItems < n.minItems {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "maxItems is below minItems"}
	}
	if patRaw, ok := obj["pattern"]; ok {
		s, ok := patRaw.(string)
		if !ok {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "pattern must be a string"}
		}
		if len(s) > MaxPatternLength {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "pattern exceeds supported length"}
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "pattern is not a valid RE2 expression"}
		}
		n.pattern = re
	}
	return n, nil
}

func parseTypes(v any, path string) (map[string]bool, error) {
	add := func(s string) (map[string]bool, error) {
		switch s {
		case "object", "array", "string", "number", "integer", "boolean", "null":
			return map[string]bool{s: true}, nil
		}
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: fmt.Sprintf("unsupported type %q", s)}
	}
	switch x := v.(type) {
	case string:
		return add(x)
	case []any:
		if len(x) == 0 {
			return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "type array must not be empty"}
		}
		out := make(map[string]bool, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "type entries must be strings"}
			}
			m, err := add(s)
			if err != nil {
				return nil, err
			}
			for k := range m {
				out[k] = true
			}
		}
		return out, nil
	default:
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: "type must be a string or array"}
	}
}

func optNumber(v any, path, field string) (*float64, error) {
	if v == nil {
		return nil, nil
	}
	num, ok := v.(json.Number)
	if !ok {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: field + " must be a number"}
	}
	f, err := num.Float64()
	if err != nil {
		return nil, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: field + " is not a finite number"}
	}
	return &f, nil
}

func optCount(v any, path, field string) (int, error) {
	if v == nil {
		return 0, nil
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: field + " must be a non-negative integer"}
	}
	i, err := num.Int64()
	if err != nil || i < 0 {
		return 0, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: field + " must be a non-negative integer"}
	}
	if i > 1_000_000 {
		return 0, &ValidationError{Reason: ReasonInvalidSchema, Path: path, Detail: field + " exceeds supported bound"}
	}
	return int(i), nil
}

// Validate checks a decoded JSON argument document against the compiled schema.
// Arguments must already be decoded with json.Number numeric preservation.
func (v *Validator) Validate(args any) error {
	if v == nil || v.root == nil {
		return ErrNilValidator
	}
	budget := MaxValidationNodes
	return v.root.validate(args, "$", &budget)
}

// ValidateRaw decodes raw JSON arguments defensively and validates them.
func (v *Validator) ValidateRaw(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return v.Validate(nil)
	}
	if len(trimmed) > MaxSchemaBytes {
		return &ValidationError{Reason: ReasonArgumentInvalid, Path: "$", Detail: "arguments exceed supported size"}
	}
	val, err := decodeStrict(trimmed)
	if err != nil {
		return &ValidationError{Reason: ReasonArgumentInvalid, Path: "$", Detail: "arguments are not valid JSON"}
	}
	return v.Validate(val)
}

func (n *node) validate(v any, path string, budget *int) error {
	*budget--
	if *budget <= 0 {
		return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "validation work budget exhausted"}
	}
	if len(n.types) > 0 && !typeMatches(n.types, v) {
		return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "value does not match declared type"}
	}
	if n.enum != nil {
		matched := false
		for _, e := range n.enum {
			if jsonEqual(e, v) {
				matched = true
				break
			}
		}
		if !matched {
			return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "value is not in the allowed enum"}
		}
	}
	if s, ok := v.(string); ok {
		runeLen := utf8.RuneCountInString(s)
		if n.minLen > 0 && runeLen < n.minLen {
			return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "string shorter than minLength"}
		}
		if n.maxLen > 0 && runeLen > n.maxLen {
			return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "string longer than maxLength"}
		}
		if n.pattern != nil && !n.pattern.MatchString(s) {
			return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "string does not match pattern"}
		}
	}
	if n.hasNumRange {
		if num, ok := numericValue(v); ok {
			if n.min != nil && num < *n.min {
				return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "number below minimum"}
			}
			if n.max != nil && num > *n.max {
				return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "number above maximum"}
			}
			if n.exMin != nil && num <= *n.exMin {
				return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "number not above exclusiveMinimum"}
			}
			if n.exMax != nil && num >= *n.exMax {
				return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "number not below exclusiveMaximum"}
			}
		}
	}
	if arr, ok := v.([]any); ok {
		if n.minItems > 0 && len(arr) < n.minItems {
			return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "array shorter than minItems"}
		}
		if n.maxItems > 0 && len(arr) > n.maxItems {
			return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: "array longer than maxItems"}
		}
		if n.items != nil {
			for i, item := range arr {
				if err := n.items.validate(item, fmt.Sprintf("%s[%d]", path, i), budget); err != nil {
					return err
				}
			}
		}
	}
	if obj, ok := v.(map[string]any); ok {
		for _, req := range n.required {
			if _, present := obj[req]; !present {
				return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: fmt.Sprintf("missing required property %q", req)}
			}
		}
		if n.closed {
			for k := range obj {
				if _, known := n.properties[k]; !known {
					return &ValidationError{Reason: ReasonArgumentInvalid, Path: path, Detail: fmt.Sprintf("unexpected property %q", k)}
				}
			}
		}
		for name, sub := range n.properties {
			if val, present := obj[name]; present {
				if err := sub.validate(val, path+"."+name, budget); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func typeMatches(types map[string]bool, v any) bool {
	switch x := v.(type) {
	case nil:
		return types["null"]
	case bool:
		return types["boolean"]
	case string:
		return types["string"]
	case json.Number:
		if types["number"] {
			return true
		}
		if types["integer"] {
			if i, err := x.Int64(); err == nil {
				_ = i
				return true
			}
			return false
		}
		return false
	case float64:
		if types["number"] {
			return true
		}
		if types["integer"] {
			return x == float64(int64(x))
		}
		return false
	case []any:
		return types["array"]
	case map[string]any:
		return types["object"]
	default:
		return false
	}
}

func numericValue(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func jsonEqual(a, b any) bool {
	if na, ok := numericValue(a); ok {
		nb, ok2 := numericValue(b)
		return ok2 && na == nb
	}
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(ab, bb)
}

func decodeStrict(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return v, nil
}
