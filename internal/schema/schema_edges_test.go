package schema_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/schema"
)

func TestValidator_NilValidatorFailsClosed(t *testing.T) {
	var v *schema.Validator
	if err := v.Validate(nil); !errors.Is(err, schema.ErrNilValidator) {
		t.Fatalf("expected ErrNilValidator, got %v", err)
	}
}

func TestCompile_BooleanAndEmptySchemas(t *testing.T) {
	empty, err := schema.Compile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := empty.Validate(map[string]any{"anything": true}); err != nil {
		t.Fatalf("empty schema must accept: %v", err)
	}
	acceptAll, err := schema.Compile(json.RawMessage(`true`))
	if err != nil {
		t.Fatal(err)
	}
	if err := acceptAll.Validate(nil); err != nil {
		t.Fatalf("boolean true schema must accept: %v", err)
	}
	if _, err := schema.Compile(json.RawMessage(`false`)); err == nil {
		t.Fatal("boolean false schema must be rejected as an unsafe no-op")
	}
}

func TestValidate_ExclusiveBoundsAndArrayBounds(t *testing.T) {
	sch := `{"type":"object","properties":{
		"n":{"type":"number","exclusiveMinimum":0,"exclusiveMaximum":10},
		"arr":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"number"}}
	}}`
	v := mustCompile(t, sch)
	ok := []string{`{"n":0.5}`, `{"arr":[1]}`, `{"arr":[1,2]}`}
	for _, args := range ok {
		if err := v.ValidateRaw(json.RawMessage(args)); err != nil {
			t.Fatalf("expected valid %s: %v", args, err)
		}
	}
	bad := []string{`{"n":0}`, `{"n":10}`, `{"arr":[]}`, `{"arr":[1,2,3]}`, `{"arr":["x"]}`}
	for _, args := range bad {
		if err := v.ValidateRaw(json.RawMessage(args)); err == nil {
			t.Fatalf("expected rejection %s", args)
		}
	}
}

func TestValidate_EnumAndNullTypes(t *testing.T) {
	v := mustCompile(t, `{"type":"object","properties":{"mode":{"enum":["a","b"]},"x":{"type":["null","string"]}}}`)
	if err := v.ValidateRaw(json.RawMessage(`{"mode":"a","x":null}`)); err != nil {
		t.Fatalf("expected valid: %v", err)
	}
	if err := v.ValidateRaw(json.RawMessage(`{"mode":"c"}`)); err == nil {
		t.Fatal("expected enum rejection")
	}
	if err := v.ValidateRaw(json.RawMessage(`{"x":1}`)); err == nil {
		t.Fatal("expected union-type rejection")
	}
}

func TestValidateRaw_DefensiveParsing(t *testing.T) {
	v := mustCompile(t, `{"type":"object"}`)
	if err := v.ValidateRaw(json.RawMessage(`{not json`)); err == nil {
		t.Fatal("expected invalid arguments rejection")
	}
	if err := v.ValidateRaw(json.RawMessage(`{} trailing`)); err == nil {
		t.Fatal("expected trailing data rejection")
	}
	if err := v.ValidateRaw(json.RawMessage(strings.Repeat("x", schema.MaxSchemaBytes+1))); err == nil {
		t.Fatal("expected oversized arguments rejection")
	}
	// Null arguments must be rejected when the schema declares an object type.
	if err := v.ValidateRaw(nil); err == nil {
		t.Fatal("null arguments must not validate against a declared object type")
	}
	if err := v.ValidateRaw(json.RawMessage(`null`)); err == nil {
		t.Fatal("explicit null arguments must not validate against a declared object type")
	}
	// A schema without a type constraint accepts any well-formed value.
	anySchema := mustCompile(t, `{}`)
	if err := anySchema.ValidateRaw(json.RawMessage(`null`)); err != nil {
		t.Fatalf("untyped schema should accept null: %v", err)
	}
}

func TestCompile_SchemaValidationErrorsAreTyped(t *testing.T) {
	_, err := schema.Compile(json.RawMessage(`{"pattern":"("}`))
	var ve *schema.ValidationError
	if !errors.As(err, &ve) || ve.Reason != schema.ReasonInvalidSchema {
		t.Fatalf("expected typed invalid-schema error, got %v", err)
	}
	_, err = schema.Compile(json.RawMessage(`{"properties":{"a":{"$ref":"x"}}}`))
	if !errors.As(err, &ve) || ve.Reason != schema.ReasonUnsupportedKeyword {
		t.Fatalf("nested unsupported keyword not rejected: %v", err)
	}
	if _, err := schema.Compile(json.RawMessage(`{"properties":"nope"}`)); err == nil {
		t.Fatal("expected properties type rejection")
	}
	if _, err := schema.Compile(json.RawMessage(`{"required":"nope"}`)); err == nil {
		t.Fatal("expected required type rejection")
	}
	if _, err := schema.Compile(json.RawMessage(`{"minLength":-1}`)); err == nil {
		t.Fatal("expected negative minLength rejection")
	}
	if _, err := schema.Compile(json.RawMessage(`{"enum":[]}`)); err == nil {
		t.Fatal("expected empty enum rejection")
	}
}
