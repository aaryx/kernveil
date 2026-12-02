package fingerprint_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/fingerprint"
)

func TestCompute_RejectsTooManyExtrasAndOversize(t *testing.T) {
	extra := map[string]json.RawMessage{}
	for i := 0; i < fingerprint.MaxMembers+1; i++ {
		extra[string(rune('a'+i))] = json.RawMessage(`1`)
	}
	if _, err := fingerprint.Compute(fingerprint.Definition{ServerID: "s", Name: "t", Extra: extra}); err == nil {
		t.Fatal("expected too-many-extras rejection")
	}

	big := strings.Repeat("a", fingerprint.MaxDefinitionBytes+1)
	if _, err := fingerprint.Compute(fingerprint.Definition{ServerID: "s", Name: "t", Description: big}); err == nil {
		t.Fatal("expected oversize definition rejection")
	}
	if _, err := fingerprint.Compute(fingerprint.Definition{
		ServerID: "s", Name: "t", Extra: map[string]json.RawMessage{"k": json.RawMessage(`{bad`)},
	}); err == nil {
		t.Fatal("expected invalid extra member rejection")
	}
	if _, err := fingerprint.Compute(fingerprint.Definition{
		ServerID: "s", Name: "t", Extra: map[string]json.RawMessage{" ": json.RawMessage(`1`)},
	}); err == nil {
		t.Fatal("expected empty extra name rejection")
	}
}

func TestCompute_RejectsTrailingJSONAndInvalidUTF8(t *testing.T) {
	if _, err := fingerprint.Compute(fingerprint.Definition{
		ServerID: "s", Name: "t", InputSchema: json.RawMessage(`{"a":1} {"b":2}`),
	}); err == nil {
		t.Fatal("expected trailing JSON rejection")
	}
	if _, err := fingerprint.Compute(fingerprint.Definition{
		ServerID: "s", Name: "t", Description: string([]byte{0xff, 0xfe}),
	}); err == nil {
		t.Fatal("expected invalid UTF-8 description rejection")
	}
}

func TestDefinitionFromMap(t *testing.T) {
	obj := map[string]json.RawMessage{
		"name":         json.RawMessage(`"read"`),
		"description":  json.RawMessage(`"d"`),
		"inputSchema":  json.RawMessage(`{"type":"object"}`),
		"outputSchema": json.RawMessage(`{"type":"object"}`),
		"annotations":  json.RawMessage(`{"readOnlyHint":true}`),
		"x_vendor":     json.RawMessage(`"hint"`),
	}
	def, err := fingerprint.DefinitionFromMap("srv", obj)
	if err != nil {
		t.Fatal(err)
	}
	if def.Name != "read" || def.Description != "d" || def.ServerID != "srv" {
		t.Fatalf("unexpected definition: %+v", def)
	}
	if _, ok := def.Extra["x_vendor"]; !ok {
		t.Fatal("unknown member not retained")
	}
	if _, err := fingerprint.DefinitionFromMap("srv", map[string]json.RawMessage{"name": json.RawMessage(`123`)}); err == nil {
		t.Fatal("expected non-string name rejection")
	}
	if _, err := fingerprint.DefinitionFromMap("srv", map[string]json.RawMessage{"description": json.RawMessage(`123`)}); err == nil {
		t.Fatal("expected non-string description rejection")
	}
}

func TestCanonicalPayloadIsStableAndProfileScoped(t *testing.T) {
	d := fingerprint.Definition{ServerID: "s", Name: "t", Description: "d"}
	a, err := fingerprint.CanonicalPayload(d)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fingerprint.CanonicalPayload(d)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("canonical payload is unstable")
	}
	if !strings.Contains(string(a), fingerprint.ProfileVersion) {
		t.Fatal("profile version not bound into the payload")
	}
}
