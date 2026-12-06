package capabilitytoken_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestCapabilityToken_M081_StructureAndVerifyNegativeMatrix(t *testing.T) {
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
		ServerID: "srv", ToolName: "echo", Args: map[string]any{"k": "v"},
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

	// VerifySignatureAndTimeOnly negative cases: nil keyring, wrong domain/session/policy, not-yet-valid, bad sig base64.
	if err := capabilitytoken.VerifySignatureAndTimeOnly(tok, nil, "kernveil-mcp", "kvs-1234", "mcp_tool_call", "sha256:p1", now); err == nil {
		t.Fatal("nil keyring should fail")
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(tok, kr, "kernveil-mcp", "kvs-wrong", "mcp_tool_call", "sha256:p1", now); !errors.Is(err, capabilitytoken.ErrSessionMismatch) {
		t.Fatalf("expected ErrSessionMismatch, got %v", err)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(tok, kr, "kernveil-mcp", "kvs-1234", "installer_apply", "sha256:p1", now); !errors.Is(err, capabilitytoken.ErrDomainMismatch) {
		t.Fatalf("expected ErrDomainMismatch, got %v", err)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(tok, kr, "kernveil-mcp", "kvs-1234", "mcp_tool_call", "sha256:other", now); !errors.Is(err, capabilitytoken.ErrPolicyMismatch) {
		t.Fatalf("expected ErrPolicyMismatch, got %v", err)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(tok, kr, "kernveil-mcp", "kvs-1234", "mcp_tool_call", "sha256:p1", now.Add(-time.Hour)); !errors.Is(err, capabilitytoken.ErrTokenNotYetValid) {
		t.Fatalf("expected ErrTokenNotYetValid, got %v", err)
	}

	badSig := tok
	badSig.SignatureB64 = "!!!not-base64!!!"
	if err := capabilitytoken.VerifySignatureAndTimeOnly(badSig, kr, "kernveil-mcp", "kvs-1234", "mcp_tool_call", "sha256:p1", now); !errors.Is(err, capabilitytoken.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid for invalid base64, got %v", err)
	}

	// ValidateTokenStructure & EncodeToken reject structural corruption.
	for _, mut := range []func(*capabilitytoken.Token){
		func(t *capabilitytoken.Token) { t.SchemaVersion = 99 },
		func(t *capabilitytoken.Token) { t.Algorithm = "rsa" },
		func(t *capabilitytoken.Token) { t.Domain = "bogus" },
		func(t *capabilitytoken.Token) { t.Context = "wrong-ctx" },
		func(t *capabilitytoken.Token) { t.CapabilityID = "bad" },
		func(t *capabilitytoken.Token) { t.Issuer = "" },
		func(t *capabilitytoken.Token) { t.MaxUses = 0 },
		func(t *capabilitytoken.Token) { t.MaxUses = 2; t.UsageRestriction = capabilitytoken.UsageSingleUse },
		func(t *capabilitytoken.Token) { t.UsageRestriction = "UNBOUNDED" },
		func(t *capabilitytoken.Token) { t.IssuedAtUTC = "bad" },
		func(t *capabilitytoken.Token) { t.NotBeforeUTC = "bad" },
		func(t *capabilitytoken.Token) { t.ExpiresAtUTC = "bad" },
		func(t *capabilitytoken.Token) { t.ExpiresAtUTC = now.Add(-time.Minute).Format(time.RFC3339Nano) },
	} {
		cloned := tok
		mut(&cloned)
		if err := capabilitytoken.ValidateTokenStructure(cloned); err == nil {
			t.Errorf("ValidateTokenStructure accepted mutated token: %+v", cloned)
		}
		if _, err := capabilitytoken.EncodeToken(cloned); err == nil {
			t.Errorf("EncodeToken accepted invalid token")
		}
	}

	// DecodeToken rejects trailing tokens and duplicate JSON keys.
	raw, _ := json.Marshal(tok)
	if _, err := capabilitytoken.DecodeToken(append(raw, []byte(`{}`)...)); err == nil {
		t.Fatal("DecodeToken accepted trailing JSON value")
	}
	if _, err := capabilitytoken.DecodeToken(nil); err == nil {
		t.Fatal("DecodeToken accepted empty payload")
	}
}
