package identity_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
)

func TestFingerprintTool_ErrorsAndStability(t *testing.T) {
	if _, err := identity.FingerprintTool(identity.ToolMetadata{ServerID: "", Name: "t"}); err == nil {
		t.Fatal("expected missing server id rejection")
	}
	if _, err := identity.FingerprintTool(identity.ToolMetadata{ServerID: "s", Name: "t", InputSchema: json.RawMessage(`{bad`)}); err == nil {
		t.Fatal("expected invalid schema rejection")
	}
	if _, err := identity.FingerprintTool(identity.ToolMetadata{ServerID: "s", Name: "t", Annotations: json.RawMessage(`{bad`)}); err == nil {
		t.Fatal("expected invalid annotations rejection")
	}
	meta := identity.ToolMetadata{ServerID: "s", Name: "t", Description: "d", InputSchema: json.RawMessage(`{"type":"object"}`)}
	a, err := identity.FingerprintTool(meta)
	if err != nil {
		t.Fatal(err)
	}
	b, err := identity.FingerprintTool(meta)
	if err != nil || a != b {
		t.Fatalf("fingerprint not stable: %s %s %v", a, b, err)
	}
	meta2 := meta
	meta2.Annotations = json.RawMessage(`{"readOnlyHint":true}`)
	c, err := identity.FingerprintTool(meta2)
	if err != nil || c == a {
		t.Fatalf("annotation change not detected: %v", err)
	}
}

func TestRegistry_ObserveGetAndDrift(t *testing.T) {
	r := identity.NewRegistry()
	now := time.Now().UTC()
	meta := identity.ToolMetadata{ServerID: "s", Name: "t", Description: "d"}

	if _, ok := r.Get(identity.ToolID{ServerID: "s", Name: "t"}); ok {
		t.Fatal("unexpected record before observation")
	}
	rec, drifted, err := r.Observe(meta, now)
	if err != nil || drifted {
		t.Fatalf("first observation errored or drifted: %v %v", err, drifted)
	}
	if rec.DriftCount != 0 {
		t.Fatalf("unexpected drift count: %d", rec.DriftCount)
	}

	meta.Description = "changed"
	rec2, drifted, err := r.Observe(meta, now.Add(time.Second))
	if err != nil || !drifted {
		t.Fatalf("expected drift detection: %v %v", err, drifted)
	}
	if !rec2.DriftDetected || rec2.DriftCount != 1 {
		t.Fatalf("drift state not recorded: %+v", rec2)
	}
	if _, _, err := r.Observe(identity.ToolMetadata{ServerID: "s", Name: ""}, now); err == nil {
		t.Fatal("expected invalid observation rejection")
	}
}

func TestToolID(t *testing.T) {
	id := identity.ToolID{ServerID: "s", Name: "t"}
	if id.String() != "s/t" || !id.Valid() {
		t.Fatalf("unexpected tool id behaviour: %s %v", id.String(), id.Valid())
	}
	if (identity.ToolID{ServerID: " ", Name: "t"}).Valid() {
		t.Fatal("whitespace server id must be invalid")
	}
}
