package capabilitytoken_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestCapability_IssueVerifyScopeDomainsAndPropertyInvariants(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	kr, err := keyring.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	keyRec, err := kr.Init("local-admin", now)
	if err != nil {
		t.Fatal(err)
	}

	action := capabilitytoken.ActionSpec{
		Domain:            capabilitytoken.DomainMCP,
		SessionID:         "kvs-111122223333444455556666",
		PolicyDigest:      "sha256:pol-a",
		ServerID:          "srv-a",
		ToolName:          "fs_read",
		ToolFingerprint:   "fp-a",
		CatalogGeneration: 1,
		Args:              map[string]any{"path": "./ws/a.txt", "count": json.Number("2")},
	}
	tok, err := capabilitytoken.Issue(kr, capabilitytoken.IssueRequest{
		Issuer:       "local-admin",
		KeyID:        keyRec.KeyID,
		Subject:      "agent:mcp",
		Audience:     "kernveil-gateway",
		Domain:       capabilitytoken.DomainMCP,
		SessionID:    action.SessionID,
		PolicyDigest: action.PolicyDigest,
		Action:       action,
		TTL:          5 * time.Minute,
	}, now)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}

	raw, err := json.Marshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := capabilitytoken.DecodeToken(raw)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	expect := capabilitytoken.VerifyExpectation{
		Audience:        "kernveil-gateway",
		SessionID:       action.SessionID,
		Domain:          capabilitytoken.DomainMCP,
		PolicyDigest:    "sha256:pol-a",
		ServerID:        "srv-a",
		ToolName:        "fs_read",
		ToolFingerprint: "fp-a",
		Action:          action,
	}
	if err := capabilitytoken.VerifyToken(decoded, kr, expect, now.Add(time.Minute)); err != nil {
		t.Fatalf("verify valid token: %v", err)
	}

	// Argument key ordering equivalence (property: canonical map stability).
	reordered := action
	reordered.Args = map[string]any{"count": json.Number("2"), "path": "./ws/a.txt"}
	expectReordered := expect
	expectReordered.Action = reordered
	if err := capabilitytoken.VerifyToken(decoded, kr, expectReordered, now.Add(time.Minute)); err != nil {
		t.Fatalf("expected canonical map order invariance: %v", err)
	}

	// Changed argument must invalidate exact action binding.
	mutated := action
	mutated.Args = map[string]any{"path": "./ws/b.txt", "count": json.Number("2")}
	expectMut := expect
	expectMut.Action = mutated
	if err := capabilitytoken.VerifyToken(decoded, kr, expectMut, now.Add(time.Minute)); !errors.Is(err, capabilitytoken.ErrActionMismatch) {
		t.Fatalf("expected ErrActionMismatch for mutated arg, got %v", err)
	}

	// Changed tool fingerprint must fail.
	expectFP := expect
	expectFP.ToolFingerprint = "fp-b"
	if err := capabilitytoken.VerifyToken(decoded, kr, expectFP, now.Add(time.Minute)); !errors.Is(err, capabilitytoken.ErrScopeMismatch) {
		t.Fatalf("expected ErrScopeMismatch for fingerprint, got %v", err)
	}

	// Cross-session reuse rejected.
	expectSess := expect
	expectSess.SessionID = "kvs-999999999999999999999999"
	if err := capabilitytoken.VerifyToken(decoded, kr, expectSess, now.Add(time.Minute)); !errors.Is(err, capabilitytoken.ErrSessionMismatch) {
		t.Fatalf("expected ErrSessionMismatch, got %v", err)
	}

	// Cross-domain reuse rejected.
	expectDom := expect
	expectDom.Domain = capabilitytoken.DomainInstaller
	if err := capabilitytoken.VerifyToken(decoded, kr, expectDom, now.Add(time.Minute)); !errors.Is(err, capabilitytoken.ErrDomainMismatch) {
		t.Fatalf("expected ErrDomainMismatch, got %v", err)
	}

	// Wrong audience rejected.
	expectAud := expect
	expectAud.Audience = "kernveil-installer"
	if err := capabilitytoken.VerifyToken(decoded, kr, expectAud, now.Add(time.Minute)); !errors.Is(err, capabilitytoken.ErrAudienceMismatch) {
		t.Fatalf("expected ErrAudienceMismatch, got %v", err)
	}

	// Policy change rejected.
	expectPol := expect
	expectPol.PolicyDigest = "sha256:pol-new"
	if err := capabilitytoken.VerifyToken(decoded, kr, expectPol, now.Add(time.Minute)); !errors.Is(err, capabilitytoken.ErrPolicyMismatch) {
		t.Fatalf("expected ErrPolicyMismatch, got %v", err)
	}

	// Expiration & before-nbf bounds rejected.
	if err := capabilitytoken.VerifyToken(decoded, kr, expect, now.Add(-time.Second)); !errors.Is(err, capabilitytoken.ErrTokenNotYetValid) {
		t.Fatalf("expected ErrTokenNotYetValid, got %v", err)
	}
	if err := capabilitytoken.VerifyToken(decoded, kr, expect, now.Add(5*time.Minute)); !errors.Is(err, capabilitytoken.ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// Duplicate JSON key rejected in DecodeToken.
	dupJSON := []byte(`{"schema_version":1,"schema_version":1,"capability_id":"kvc-111122223333"}`)
	if _, err := capabilitytoken.DecodeToken(dupJSON); !errors.Is(err, capabilitytoken.ErrTokenMalformed) {
		t.Fatalf("expected duplicate JSON key failure, got %v", err)
	}

	// Revoking signing key invalidates previously issued tokens.
	if _, err := kr.Revoke(keyRec.KeyID, "compromised", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := capabilitytoken.VerifyToken(decoded, kr, expect, now.Add(2*time.Minute)); !errors.Is(err, capabilitytoken.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid after key revocation, got %v", err)
	}
}

func TestIssueWithDigestPreservesSaltedDigestAcrossScrubbedArgs(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}

	fullSpec := capabilitytoken.ActionSpec{
		Domain:       capabilitytoken.DomainMCP,
		SessionID:    "kvs-111111111111111111111111",
		PolicyDigest: "sha256:pol1",
		ServerID:     "srv",
		ToolName:     "run",
		ActionSalt:   "fixed-salt-01",
		Args:         map[string]any{"secret_cmd": "echo hi"},
	}
	digest, err := capabilitytoken.ComputeActionDigest(fullSpec)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate scrubbed Args saved in durable request record.
	scrubbedSpec := fullSpec
	scrubbedSpec.Args = nil

	tok, err := capabilitytoken.IssueWithDigest(kr, capabilitytoken.IssueRequest{
		Issuer:           "local-operator",
		Subject:          "agent-alpha",
		Audience:         "kernveil-mcp",
		SessionID:        fullSpec.SessionID,
		Domain:           capabilitytoken.DomainMCP,
		ResourceIdentity: "srv/run",
		ServerID:         "srv",
		ToolName:         "run",
		PolicyDigest:     "sha256:pol1",
		Action:           scrubbedSpec,
		TTL:              2 * time.Minute,
		MaxUses:          1,
	}, digest, now)
	if err != nil {
		t.Fatalf("IssueWithDigest failed: %v", err)
	}

	// VerifyToken with fullArgs succeeds, while tampered args fail.
	expect := capabilitytoken.VerifyExpectation{
		Audience:     "kernveil-mcp",
		SessionID:    fullSpec.SessionID,
		Domain:       capabilitytoken.DomainMCP,
		ServerID:     "srv",
		ToolName:     "run",
		PolicyDigest: "sha256:pol1",
		Action:       fullSpec,
	}
	if err := capabilitytoken.VerifyToken(tok, kr, expect, now.Add(time.Second)); err != nil {
		t.Fatalf("expected VerifyToken pass with original full args: %v", err)
	}

	expectBad := expect
	expectBad.Action.Args = map[string]any{"secret_cmd": "rm -rf /"}
	if err := capabilitytoken.VerifyToken(tok, kr, expectBad, now.Add(time.Second)); !errors.Is(err, capabilitytoken.ErrActionMismatch) {
		t.Fatalf("expected ErrActionMismatch for mutated args, got %v", err)
	}
}
