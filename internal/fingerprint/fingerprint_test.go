package fingerprint_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/fingerprint"
)

func def(server, name, desc string, schema string) fingerprint.Definition {
	return fingerprint.Definition{
		ServerID:    server,
		Name:        name,
		Description: desc,
		InputSchema: json.RawMessage(schema),
	}
}

func TestCompute_KeyOrderAndWhitespaceInvariant(t *testing.T) {
	a := def("srv", "read", "Read file", `{"type":"object","properties":{"path":{"type":"string"}}}`)
	b := def("srv", "read", "Read file", "{ \"properties\" : { \"path\" : { \"type\" : \"string\" } }, \"type\" : \"object\" }")
	fa, err := fingerprint.Compute(a)
	if err != nil {
		t.Fatal(err)
	}
	fb, err := fingerprint.Compute(b)
	if err != nil {
		t.Fatal(err)
	}
	if fa != fb {
		t.Fatalf("semantically equal schemas produced different fingerprints: %s vs %s", fa, fb)
	}
	if len(fa) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(fa))
	}
}

func TestCompute_MaterialChangesDetected(t *testing.T) {
	base := def("srv", "read", "Read file", `{"type":"object"}`)
	baseFP, err := fingerprint.Compute(base)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]fingerprint.Definition{
		"name":             def("srv", "read2", "Read file", `{"type":"object"}`),
		"description":      def("srv", "read", "Read file (modified)", `{"type":"object"}`),
		"description-less": def("srv", "read", "", `{"type":"object"}`),
		"schema":           def("srv", "read", "Read file", `{"type":"object","required":["path"]}`),
		"server":           def("other-srv", "read", "Read file", `{"type":"object"}`),
	}
	for name, mutated := range cases {
		fp, err := fingerprint.Compute(mutated)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if fp == baseFP {
			t.Fatalf("material change %q did not change the fingerprint", name)
		}
	}
}

func TestCompute_AbsentVersusNullDistinguished(t *testing.T) {
	absent := fingerprint.Definition{ServerID: "s", Name: "t"}
	explicitNull := fingerprint.Definition{ServerID: "s", Name: "t", InputSchema: json.RawMessage("null")}
	emptyObject := fingerprint.Definition{ServerID: "s", Name: "t", InputSchema: json.RawMessage("{}")}

	fa, _ := fingerprint.Compute(absent)
	fn, err := fingerprint.Compute(explicitNull)
	if err != nil {
		t.Fatal(err)
	}
	fo, _ := fingerprint.Compute(emptyObject)
	if fa == fn || fa == fo || fn == fo {
		t.Fatalf("absent/null/empty-object members must be distinguishable: %s %s %s", fa, fn, fo)
	}
}

func TestCompute_UnknownMembersBound(t *testing.T) {
	base := fingerprint.Definition{ServerID: "s", Name: "t", Description: "d"}
	withExtra := fingerprint.Definition{
		ServerID: "s", Name: "t", Description: "d",
		Extra: map[string]json.RawMessage{"x_vendor_hint": json.RawMessage(`"destructive"`)},
	}
	a, _ := fingerprint.Compute(base)
	b, err := fingerprint.Compute(withExtra)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("unknown top-level member was silently ignored")
	}
}

func TestCompute_RejectsInvalidDefinitions(t *testing.T) {
	bad := []fingerprint.Definition{
		{ServerID: "", Name: "t"},
		{ServerID: "s", Name: "   "},
		{ServerID: "s", Name: "t", InputSchema: json.RawMessage(`{not json`)},
	}
	for i, d := range bad {
		if _, err := fingerprint.Compute(d); err == nil {
			t.Fatalf("case %d: expected rejection", i)
		}
	}
}

func TestCompute_StableAcrossRepeatedCalls(t *testing.T) {
	d := def("srv", "read", "Read file", `{"type":"object","properties":{"a":{"type":"number"}}}`)
	first, err := fingerprint.Compute(d)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		fp, err := fingerprint.Compute(d)
		if err != nil || fp != first {
			t.Fatalf("unstable fingerprint at iteration %d: %s vs %s (%v)", i, fp, first, err)
		}
	}
}

func FuzzComputeDeterministic(f *testing.F) {
	f.Add("srv", "read", "desc", `{"type":"object"}`)
	f.Add("", "", "", "")
	f.Add("s", "t", string([]byte{0xff, 0xfe}), "{}")
	f.Fuzz(func(t *testing.T, server, name, desc, schema string) {
		if !strings.HasPrefix(strings.TrimSpace(schema), "{") && strings.TrimSpace(schema) != "" &&
			strings.TrimSpace(schema) != "null" {
			return
		}
		d := fingerprint.Definition{
			ServerID: server, Name: name, Description: desc,
			InputSchema: json.RawMessage(schema),
		}
		a, errA := fingerprint.Compute(d)
		b, errB := fingerprint.Compute(d)
		if (errA == nil) != (errB == nil) {
			t.Fatalf("non-deterministic error result")
		}
		if errA == nil && a != b {
			t.Fatalf("non-deterministic fingerprint")
		}
		if errA == nil && len(a) != 64 {
			t.Fatalf("invalid fingerprint length %d", len(a))
		}
	})
}
