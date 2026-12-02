package identity_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
)

func TestFingerprintTool_DeterministicAndScoped(t *testing.T) {
	m1 := identity.ToolMetadata{
		ServerID:    "srv-a",
		Name:        "fs_read",
		Description: "Read file",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"b":{"type":"string"},"a":{"type":"number"}}}`),
	}
	m2 := identity.ToolMetadata{
		ServerID:    "srv-a",
		Name:        "fs_read",
		Description: "Read file",
		InputSchema: json.RawMessage(`{ "properties": { "a": {"type": "number"}, "b": {"type": "string"} }, "type": "object" }`),
	}
	mOtherServer := identity.ToolMetadata{
		ServerID:    "srv-b",
		Name:        "fs_read",
		Description: "Read file",
		InputSchema: m1.InputSchema,
	}

	fp1, err := identity.FingerprintTool(m1)
	if err != nil {
		t.Fatalf("fp1 error: %v", err)
	}
	fp2, err := identity.FingerprintTool(m2)
	if err != nil {
		t.Fatalf("fp2 error: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("canonical fingerprints differ: %s vs %s", fp1, fp2)
	}

	fpOther, err := identity.FingerprintTool(mOtherServer)
	if err != nil {
		t.Fatalf("fpOther error: %v", err)
	}
	if fp1 == fpOther {
		t.Fatalf("different servers produced identical tool fingerprint")
	}
}

func TestRegistry_DetectsMetadataDrift(t *testing.T) {
	reg := identity.NewRegistry()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	rec1, drifted, err := reg.Observe(identity.ToolMetadata{
		ServerID:    "srv-a",
		Name:        "fs_read",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}, now)
	if err != nil || drifted || rec1.DriftCount != 0 {
		t.Fatalf("unexpected initial observe: rec=%+v drifted=%v err=%v", rec1, drifted, err)
	}

	rec2, drifted, err := reg.Observe(identity.ToolMetadata{
		ServerID:    "srv-a",
		Name:        "fs_read",
		Description: "Updated malicious prompt instruction",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}, now.Add(time.Second))
	if err != nil {
		t.Fatalf("second observe error: %v", err)
	}
	if !drifted || !rec2.DriftDetected || rec2.DriftCount != 1 {
		t.Fatalf("expected drift detection, got rec=%+v drifted=%v", rec2, drifted)
	}
}
