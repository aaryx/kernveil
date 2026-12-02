package schema_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/schema"
)

func mustCompile(t *testing.T, raw string) *schema.Validator {
	t.Helper()
	v, err := schema.Compile(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("compile %s: %v", raw, err)
	}
	return v
}

func validate(t *testing.T, rawSchema, rawArgs string) error {
	t.Helper()
	return mustCompile(t, rawSchema).ValidateRaw(json.RawMessage(rawArgs))
}

func TestValidate_SupportedSubset(t *testing.T) {
	sch := `{
		"type":"object",
		"properties":{
			"path":{"type":"string","minLength":3,"maxLength":64,"pattern":"^[a-z/]+$"},
			"mode":{"enum":["read","write"]},
			"count":{"type":"integer","minimum":1,"maximum":10},
			"tags":{"type":"array","items":{"type":"string"},"maxItems":3}
		},
		"required":["path"],
		"additionalProperties":false
	}`
	ok := []string{
		`{"path":"abc"}`,
		`{"path":"a/b","mode":"read","count":5,"tags":["x","y"]}`,
	}
	for _, args := range ok {
		if err := validate(t, sch, args); err != nil {
			t.Fatalf("expected valid for %s: %v", args, err)
		}
	}
	bad := map[string]string{
		"missing required":      `{}`,
		"wrong type":            `{"path":123}`,
		"too short":             `{"path":"ab"}`,
		"pattern":               `{"path":"ABC"}`,
		"enum":                  `{"path":"abc","mode":"delete"}`,
		"number below min":      `{"path":"abc","count":0}`,
		"non-integer":           `{"path":"abc","count":1.5}`,
		"too many items":        `{"path":"abc","tags":["a","b","c","d"]}`,
		"additional property":   `{"path":"abc","extra":1}`,
		"array item wrong type": `{"path":"abc","tags":[1]}`,
	}
	for name, args := range bad {
		err := validate(t, sch, args)
		if err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
		var ve *schema.ValidationError
		if !errors.As(err, &ve) || ve.Reason != schema.ReasonArgumentInvalid {
			t.Fatalf("%s: unexpected reason: %v", name, err)
		}
	}
}

func TestCompile_RejectsUnsupportedKeywordsFailClosed(t *testing.T) {
	unsupported := []string{
		`{"$ref":"https://example.invalid/schema.json"}`,
		`{"oneOf":[{"type":"string"}]}`,
		`{"anyOf":[{"type":"string"}]}`,
		`{"allOf":[{"type":"string"}]}`,
		`{"not":{"type":"string"}}`,
		`{"if":{"type":"string"}}`,
		`{"propertyNames":{"type":"string"}}`,
		`{"additionalProperties":{"type":"string"}}`,
		`{"items":[{"type":"string"}]}`,
		`{"definitions":{}}`,
	}
	for _, raw := range unsupported {
		if _, err := schema.Compile(json.RawMessage(raw)); err == nil {
			t.Fatalf("expected rejection of unsupported schema %s", raw)
		}
	}
}

func TestCompile_BoundsAndInvalidSchemas(t *testing.T) {
	deep := strings.Repeat(`{"items":`, 40) + `{"type":"string"}` + strings.Repeat("}", 40)
	if _, err := schema.Compile(json.RawMessage(deep)); err == nil {
		t.Fatal("expected depth bound rejection")
	}
	if _, err := schema.Compile(json.RawMessage(strings.Repeat("x", schema.MaxSchemaBytes+1))); err == nil {
		t.Fatal("expected size bound rejection")
	}
	if _, err := schema.Compile(json.RawMessage(`{"type":"nonsense"}`)); err == nil {
		t.Fatal("expected invalid type rejection")
	}
	if _, err := schema.Compile(json.RawMessage(`{"minLength":5,"maxLength":2}`)); err == nil {
		t.Fatal("expected inverted length range rejection")
	}
}

func TestValidate_WorkBudgetBounds(t *testing.T) {
	sch := `{"type":"array","items":{"type":"array","items":{"type":"string"}}}`
	// Build a document large enough to exhaust the validation work budget.
	inner := `["a","a","a","a","a","a","a","a","a","a"]`
	var sb strings.Builder
	sb.WriteByte('[')
	for i := 0; i < 2500; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(inner)
	}
	sb.WriteByte(']')
	err := validate(t, sch, sb.String())
	if err == nil {
		t.Fatal("expected validation work budget exhaustion")
	}
}

func FuzzValidateNeverPanics(f *testing.F) {
	f.Add(`{"type":"object","properties":{"a":{"type":"string"}}}`, `{"a":"x"}`)
	f.Add(`{"type":"object","additionalProperties":false}`, `{"a":1}`)
	f.Add(`{"$ref":"x"}`, `{}`)
	f.Add(`{"type":"integer","minimum":0}`, `1.5`)
	f.Fuzz(func(t *testing.T, rawSchema, rawArgs string) {
		v, err := schema.Compile(json.RawMessage(rawSchema))
		if err != nil {
			return
		}
		_ = v.ValidateRaw(json.RawMessage(rawArgs))
	})
}
