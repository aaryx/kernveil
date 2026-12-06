package schema

import (
	"encoding/json"
	"testing"
)

func TestSchema_M081_TypeMatchesNumericAndEqualityEdges(t *testing.T) {
	if !typeMatches(map[string]bool{"null": true}, nil) ||
		!typeMatches(map[string]bool{"boolean": true}, true) ||
		!typeMatches(map[string]bool{"string": true}, "hi") ||
		!typeMatches(map[string]bool{"number": true}, float64(1.5)) ||
		!typeMatches(map[string]bool{"integer": true}, float64(42)) ||
		typeMatches(map[string]bool{"integer": true}, float64(1.5)) ||
		typeMatches(map[string]bool{"integer": true}, json.Number("1.5")) ||
		!typeMatches(map[string]bool{"array": true}, []any{1}) ||
		!typeMatches(map[string]bool{"object": true}, map[string]any{"a": 1}) ||
		typeMatches(map[string]bool{"string": true}, struct{}{}) {
		t.Fatal("typeMatches behavior mismatch")
	}
	if _, ok := numericValue("not-number"); ok {
		t.Fatal("expected non-numeric numericValue false")
	}
	if !jsonEqual(json.Number("5"), float64(5)) || !jsonEqual(map[string]any{"a": 1}, map[string]any{"a": 1}) || jsonEqual(func() {}, "x") {
		t.Fatal("jsonEqual mismatch")
	}
}
