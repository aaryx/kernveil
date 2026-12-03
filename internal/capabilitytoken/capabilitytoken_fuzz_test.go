package capabilitytoken_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestCapabilityAllDomainsEncodeVerifyErrors(t *testing.T) {
	now := time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)
	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops", now); err != nil {
		t.Fatal(err)
	}

	// DomainInstaller token + EncodeToken + VerifySignatureAndTimeOnly.
	instTok, err := capabilitytoken.Issue(kr, capabilitytoken.IssueRequest{
		Issuer:       "ops",
		Subject:      "installer",
		Audience:     "kernveil-installer",
		SessionID:    "kvs-111111111111111111111111",
		Domain:       capabilitytoken.DomainInstaller,
		PolicyDigest: "sha256:pol1",
		PlanDigest:   "sha256:plan1",
		Action: capabilitytoken.ActionSpec{
			Domain:          capabilitytoken.DomainInstaller,
			SessionID:       "kvs-111111111111111111111111",
			PolicyDigest:    "sha256:pol1",
			PlanID:          "plan-1",
			PlanDigest:      "sha256:plan1",
			Ecosystem:       "npm",
			ArtifactDigests: map[string]string{"app@1.0.0": "sha256:aaa"},
		},
		TTL:     2 * time.Minute,
		MaxUses: 1,
	}, now)
	if err != nil {
		t.Fatalf("Issue DomainInstaller failed: %v", err)
	}
	encoded, err := capabilitytoken.EncodeToken(instTok)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := capabilitytoken.DecodeToken(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(dec, kr, "kernveil-installer", "kvs-111111111111111111111111", capabilitytoken.DomainInstaller, "sha256:pol1", now.Add(time.Second)); err != nil {
		t.Fatalf("VerifySignatureAndTimeOnly failed: %v", err)
	}
	if err := capabilitytoken.VerifySignatureAndTimeOnly(dec, kr, "wrong-aud", "", "", "", now.Add(time.Second)); !errors.Is(err, capabilitytoken.ErrAudienceMismatch) {
		t.Fatalf("expected ErrAudienceMismatch, got %v", err)
	}

	// DomainConfinedExec & DomainAdminApproval digest computation & error checks.
	execTok, err := capabilitytoken.Issue(kr, capabilitytoken.IssueRequest{
		Issuer:               "ops",
		Subject:              "runner",
		Audience:             "kernveil-sandbox",
		SessionID:            "kvs-111111111111111111111111",
		Domain:               capabilitytoken.DomainConfinedExec,
		PolicyDigest:         "sha256:pol-run",
		SandboxProfileDigest: "sha256:prof-1",
		Action: capabilitytoken.ActionSpec{
			Domain:               capabilitytoken.DomainConfinedExec,
			SessionID:            "kvs-111111111111111111111111",
			PolicyDigest:         "sha256:pol-run",
			Executable:           "/bin/echo",
			ExecArgs:             []string{"hi"},
			Env:                  []string{"B=2", "A=1"},
			SandboxProfileDigest: "sha256:prof-1",
		},
		TTL:     2 * time.Minute,
		MaxUses: 2,
	}, now)
	if err != nil || execTok.UsageRestriction != capabilitytoken.UsageBounded {
		t.Fatalf("DomainConfinedExec unexpected: tok=%+v err=%v", execTok, err)
	}
	if _, err := capabilitytoken.ComputeActionDigest(capabilitytoken.ActionSpec{
		Domain: capabilitytoken.DomainAdminApproval, SessionID: "kvs-1", PolicyDigest: "p", ApprovalID: "kva-1", TargetActionDigest: "aa",
	}); err != nil {
		t.Fatalf("DomainAdminApproval ComputeActionDigest failed: %v", err)
	}

	// Reject malformed parameters cleanly.
	if _, err := capabilitytoken.IssueWithDigest(kr, capabilitytoken.IssueRequest{Issuer: "ops"}, "not-hex", now); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected ErrTokenMalformed for non-hex digest, got %v", err)
	}
	if _, err := capabilitytoken.ComputeActionDigest(capabilitytoken.ActionSpec{Domain: "bad"}); !errors.Is(err, capabilitytoken.ErrDomainMismatch) {
		t.Fatalf("expected ErrDomainMismatch, got %v", err)
	}
	if _, err := capabilitytoken.ComputeActionDigest(capabilitytoken.ActionSpec{Domain: capabilitytoken.DomainMCP, SessionID: "s", PolicyDigest: "p"}); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected ErrTokenMalformed on missing MCP fields, got %v", err)
	}
	if _, err := capabilitytoken.ComputeActionDigest(capabilitytoken.ActionSpec{Domain: capabilitytoken.DomainInstaller, SessionID: "s", PolicyDigest: "p"}); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected ErrTokenMalformed on missing Installer fields, got %v", err)
	}
	if _, err := capabilitytoken.ComputeActionDigest(capabilitytoken.ActionSpec{Domain: capabilitytoken.DomainConfinedExec, SessionID: "s", PolicyDigest: "p"}); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected ErrTokenMalformed on missing ConfinedExec fields, got %v", err)
	}
	if _, err := capabilitytoken.ComputeActionDigest(capabilitytoken.ActionSpec{Domain: capabilitytoken.DomainAdminApproval, SessionID: "s", PolicyDigest: "p"}); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected ErrTokenMalformed on missing AdminApproval fields, got %v", err)
	}

	// ValidateTokenStructure error paths.
	bad := dec
	bad.UsageRestriction = capabilitytoken.UsageSingleUse
	bad.MaxUses = 2
	if err := capabilitytoken.ValidateTokenStructure(bad); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected ErrTokenMalformed on SINGLE_USE max_uses=2, got %v", err)
	}
	bad2 := dec
	bad2.Context = "kernveil-cap-v1:wrong"
	if err := capabilitytoken.ValidateTokenStructure(bad2); !errors.Is(err, capabilitytoken.ErrDomainMismatch) {
		t.Fatalf("expected ErrDomainMismatch on wrong context, got %v", err)
	}
	_ = json.Marshal
	_ = strings.Contains
}

func FuzzDecodeCapabilityToken(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"capability_id":"kvc-111122223333","algorithm":"Ed25519ctx","context":"kernveil-cap-v1:mcp_tool_call","issuer":"ops","key_id":"kvk-1","subject":"s","audience":"a","session_id":"kvs-1","domain":"mcp_tool_call","policy_digest":"p","action_digest":"d","issued_at_utc":"2026-08-03T12:00:00Z","not_before_utc":"2026-08-03T12:00:00Z","expires_at_utc":"2026-08-03T12:01:00Z","usage_restriction":"SINGLE_USE","max_uses":1,"bearer_model":"SIGNED_BEARER_CREDENTIAL_NOT_POP","signature_b64":"AA=="}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		tok, err := capabilitytoken.DecodeToken(raw)
		if err != nil {
			return
		}
		if err := capabilitytoken.ValidateTokenStructure(tok); err == nil && tok.SchemaVersion != capabilitytoken.SchemaVersion {
			t.Fatalf("unexpected schema %d", tok.SchemaVersion)
		}
	})
}

func FuzzComputeActionDigest(f *testing.F) {
	f.Add("srv", "tool", "salt", "val")
	f.Fuzz(func(t *testing.T, srv, tool, salt, val string) {
		spec := capabilitytoken.ActionSpec{
			Domain:       capabilitytoken.DomainMCP,
			SessionID:    "kvs-111111111111111111111111",
			PolicyDigest: "sha256:p",
			ServerID:     srv,
			ToolName:     tool,
			ActionSalt:   salt,
			Args:         map[string]any{"k": val},
		}
		d1, err1 := capabilitytoken.ComputeActionDigest(spec)
		d2, err2 := capabilitytoken.ComputeActionDigest(spec)
		if (err1 == nil) != (err2 == nil) || d1 != d2 {
			t.Fatalf("non-deterministic ActionDigest")
		}
	})
}
