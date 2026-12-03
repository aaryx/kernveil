package capabilitytoken_test

import (
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestCapabilityToken_EncodeDecodeAndSignatureOnly(t *testing.T) {
	now := time.Now().UTC()
	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := kr.Init("ops-cap", now)
	if err != nil {
		t.Fatal(err)
	}

	act := capabilitytoken.ActionSpec{
		Domain: "mcp_tool_call", SessionID: "kvs-1234", PolicyDigest: "sha256:p1",
		ServerID: "srv", ToolName: "echo", Args: map[string]any{"x": map[string]any{"nested": []any{1, 2}}},
	}
	dig, err := capabilitytoken.ComputeActionDigest(act)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := capabilitytoken.IssueWithDigest(kr, capabilitytoken.IssueRequest{
		Issuer: "ops-cap", KeyID: rec.KeyID, Subject: "agent",
		Audience: "kernveil-mcp", SessionID: "kvs-1234", Domain: "mcp_tool_call",
		PolicyDigest: "sha256:p1", ResourceIdentity: "srv/echo", ServerID: "srv", ToolName: "echo",
		Action: act, TTL: 5 * time.Minute, MaxUses: 1,
	}, dig, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := capabilitytoken.ValidateTokenStructure(tok); err != nil {
		t.Fatalf("ValidateTokenStructure: %v", err)
	}
	raw, err := capabilitytoken.EncodeToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := capabilitytoken.DecodeToken(raw)
	if err != nil || decoded.CapabilityID != tok.CapabilityID {
		t.Fatalf("DecodeToken mismatch: err=%v dec=%+v", err, decoded)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(decoded, kr, "kernveil-mcp", "kvs-1234", "mcp_tool_call", "sha256:p1", now); err != nil {
		t.Fatalf("VerifySignatureAndTimeOnly failed: %v", err)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(decoded, kr, "wrong-aud", "kvs-1234", "mcp_tool_call", "sha256:p1", now); err == nil {
		t.Fatal("expected audience mismatch error")
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(decoded, kr, "kernveil-mcp", "kvs-1234", "mcp_tool_call", "sha256:p1", now.Add(time.Hour)); err == nil {
		t.Fatal("expected expiry error")
	}
}
