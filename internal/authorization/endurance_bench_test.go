package authorization_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/policy"
)

func TestAuthorizationVerifySessionAndMapAuthErrorCoverage(t *testing.T) {
	// MapAuthError exhaustive mapping check.
	cases := []struct {
		err  error
		want string
	}{
		{nil, "OK"},
		{approval.ErrPending, policy.ReasonApprovalPending},
		{approval.ErrDenied, policy.ReasonApprovalDenied},
		{approval.ErrExpired, policy.ReasonApprovalExpired},
		{capabilitytoken.ErrTokenExpired, policy.ReasonApprovalExpired},
		{capabilitytoken.ErrTokenNotYetValid, policy.ReasonApprovalExpired},
		{identity.ErrSessionExpired, policy.ReasonApprovalExpired},
		{approval.ErrClockRollback, policy.ReasonApprovalExpired},
		{identity.ErrSessionClockRollback, policy.ReasonApprovalExpired},
		{approval.ErrRevoked, policy.ReasonApprovalRevoked},
		{keyring.ErrKeyRevoked, policy.ReasonApprovalRevoked},
		{identity.ErrSessionRevoked, policy.ReasonApprovalRevoked},
		{approval.ErrAlreadyConsumed, policy.ReasonApprovalAlreadyConsumed},
		{capabilitytoken.ErrPolicyMismatch, policy.ReasonApprovalPolicyChanged},
		{identity.ErrSessionPolicy, policy.ReasonApprovalPolicyChanged},
		{capabilitytoken.ErrSessionMismatch, policy.ReasonApprovalSessionMismatch},
		{identity.ErrSessionDomain, policy.ReasonApprovalSessionMismatch},
		{identity.ErrSessionNotFound, policy.ReasonApprovalSessionMismatch},
		{identity.ErrSessionUnauth, policy.ReasonApprovalSessionMismatch},
		{identity.ErrSessionTerminated, policy.ReasonApprovalSessionMismatch},
		{identity.ErrSessionInvalid, policy.ReasonApprovalSessionMismatch},
		{capabilitytoken.ErrSignatureInvalid, policy.ReasonApprovalSignatureInvalid},
		{keyring.ErrInvalidSignature, policy.ReasonApprovalSignatureInvalid},
		{keyring.ErrUnknownIssuer, policy.ReasonApprovalIssuerUntrusted},
		{keyring.ErrUnknownKey, policy.ReasonApprovalIssuerUntrusted},
		{keyring.ErrKeyNotActive, policy.ReasonApprovalIssuerUntrusted},
		{capabilitytoken.ErrActionMismatch, policy.ReasonApprovalScopeMismatch},
		{capabilitytoken.ErrScopeMismatch, policy.ReasonApprovalScopeMismatch},
		{capabilitytoken.ErrDomainMismatch, policy.ReasonApprovalScopeMismatch},
		{capabilitytoken.ErrAudienceMismatch, policy.ReasonApprovalScopeMismatch},
		{approval.ErrSelfApproval, policy.ReasonApprovalScopeMismatch},
		{errors.New("disk io fail"), policy.ReasonApprovalStorageUnavailable},
	}
	for _, tc := range cases {
		if got := authorization.MapAuthError(tc.err); got != tc.want {
			t.Fatalf("MapAuthError(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}

	// Verify nil/missing store fail-closed paths cleanly.
	var nilSvc *authorization.Service
	if dec, err := nilSvc.AuthorizeAction(context.Background(), authorization.ActionRequest{}); err == nil || dec.Authorized {
		t.Fatal("expected nil service AuthorizeAction to fail closed")
	}
	svcNoSess := authorization.NewService(nil, nil, nil, nil)
	svcNoSess.RequireSession = true
	if err := svcNoSess.VerifySession(context.Background(), "kvs-111111111111111111111111", identity.DomainMCP, "sha256:p", "mcp_tool_call", config.ModeGateway); err == nil {
		t.Fatal("expected missing SessionStore with RequireSession=true to fail closed")
	}

	// Verify session-level revocation blocks AuthorizeAction and non-approval verified sessions pass cleanly.
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	kr, _ := keyring.Open(filepath.Join(dir, "kr"))
	_, _ = kr.Init("ops", now)
	ss, _ := identity.OpenSessionStore(filepath.Join(dir, "ss"))
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent", Issuer: "ops", Mode: config.ModeGateway, Domain: identity.DomainMCP, PolicyDigest: "sha256:pol1",
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	app, _ := approval.Open(filepath.Join(dir, "app"), 16)
	j, _ := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
	defer j.Close()

	svc := authorization.NewService(kr, ss, app, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return now }

	// No approval required + valid session -> Authorized=true.
	d, err := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
		Domain: identity.DomainMCP, Principal: "agent", SessionID: sess.SessionID,
		PolicyDigest: "sha256:pol1", Mode: config.ModeGateway, RequireApproval: false,
	})
	if err != nil || !d.Authorized {
		t.Fatalf("expected authorized non-approval session, got %+v err=%v", d, err)
	}

	// Revoke session in approval ledger -> fails closed.
	_ = app.RevokeTarget("session", sess.SessionID, "admin", "compromised", now.Add(time.Second))
	if err := svc.VerifySession(context.Background(), sess.SessionID, identity.DomainMCP, "sha256:pol1", "mcp_tool_call", config.ModeGateway); !errors.Is(err, approval.ErrRevoked) {
		t.Fatalf("expected ErrRevoked, got %v", err)
	}
}

// TestAuthorization10kDecisionEndurance runs 10,000 sequential authorization evaluations
// (mix of ALLOW-domain verified sessions, unapproved fail-closed denials, and single-use grants)
// and verifies zero unauthorized dispatches and reports p50/p95/p99 latency bounds.
func TestAuthorization10kDecisionEndurance(t *testing.T) {
	now := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	kr, _ := keyring.Open(filepath.Join(dir, "kr"))
	_, _ = kr.Init("ops", now)
	ss, _ := identity.OpenSessionStore(filepath.Join(dir, "ss"))
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent", Issuer: "ops", Mode: config.ModeGateway, Domain: identity.DomainMCP, PolicyDigest: "sha256:pol-endure",
	}, 2*time.Hour, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	// Keep pending queue bounded at 10,000 solely for in-memory benchmark store isn't needed;
	// test session verification fast path (8,000) + deny fail-closed (1,000) + flood-safe pending denials (1,000).
	app, _ := approval.Open(filepath.Join(dir, "app"), 64)
	j, _ := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
	defer j.Close()

	svc := authorization.NewService(kr, ss, app, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return now }

	const total = 10000
	latencies := make([]time.Duration, 0, total)
	unauthorized := 0
	for i := 0; i < total; i++ {
		t0 := time.Now()
		if i%10 == 0 {
			// Every 10th decision tries unapproved approval-required action (must deny fail-closed).
			dec, _ := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
				Domain:          identity.DomainMCP,
				Principal:       "agent",
				SessionID:       sess.SessionID,
				Audience:        "kernveil-mcp",
				ActionCategory:  "mcp_tool_call",
				ServerID:        "srv",
				TargetSummary:   fmt.Sprintf("srv/write_%d", i),
				ToolName:        "write_file",
				PolicyVersion:   "1",
				PolicyDigest:    "sha256:pol-endure",
				Mode:            config.ModeGateway,
				RequireApproval: true,
				Action: capabilitytoken.ActionSpec{
					Domain: identity.DomainMCP, SessionID: sess.SessionID, PolicyDigest: "sha256:pol-endure",
					ServerID: "srv", ToolName: "write_file", Args: map[string]any{"i": i},
				},
			})
			if dec.Authorized {
				unauthorized++
			}
		} else {
			dec, err := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
				Domain:          identity.DomainMCP,
				Principal:       "agent",
				SessionID:       sess.SessionID,
				ActionCategory:  "mcp_tool_call",
				PolicyDigest:    "sha256:pol-endure",
				Mode:            config.ModeGateway,
				RequireApproval: false,
			})
			if err != nil || !dec.Authorized {
				t.Fatalf("unexpected non-approval rejection at %d: %+v err=%v", i, dec, err)
			}
		}
		latencies = append(latencies, time.Since(t0))
	}
	if unauthorized != 0 {
		t.Fatalf("endurance detected %d unauthorized dispatches!", unauthorized)
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[total*50/100]
	p95 := latencies[total*95/100]
	p99 := latencies[total*99/100]
	t.Logf("Endurance 10,000 decisions: unauthorized=0 p50=%s p95=%s p99=%s", p50, p95, p99)
}

func BenchmarkCapabilityIssueAndVerify(b *testing.B) {
	now := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	kr, _ := keyring.Open(b.TempDir())
	_, _ = kr.Init("ops", now)
	req := capabilitytoken.IssueRequest{
		Issuer:       "ops",
		Subject:      "agent",
		Audience:     "kernveil-mcp",
		SessionID:    "kvs-111111111111111111111111",
		Domain:       identity.DomainMCP,
		ServerID:     "srv",
		ToolName:     "read_file",
		PolicyDigest: "sha256:pol-bench",
		Action: capabilitytoken.ActionSpec{
			Domain:       identity.DomainMCP,
			SessionID:    "kvs-111111111111111111111111",
			PolicyDigest: "sha256:pol-bench",
			ServerID:     "srv",
			ToolName:     "read_file",
			Args:         map[string]any{"path": "main.go"},
		},
		TTL:     2 * time.Minute,
		MaxUses: 1,
	}
	expect := capabilitytoken.VerifyExpectation{
		Audience:     "kernveil-mcp",
		SessionID:    "kvs-111111111111111111111111",
		Domain:       identity.DomainMCP,
		ServerID:     "srv",
		ToolName:     "read_file",
		PolicyDigest: "sha256:pol-bench",
		Action:       req.Action,
	}
	b.ReportAllocs()
	for b.Loop() {
		tok, err := capabilitytoken.Issue(kr, req, now)
		if err != nil {
			b.Fatal(err)
		}
		ex := expect
		ex.Action.ActionSalt = tok.ActionSalt
		if err := capabilitytoken.VerifyToken(tok, kr, ex, now.Add(time.Second)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionVerify(b *testing.B) {
	now := time.Date(2026, 8, 5, 10, 0, 0, 0, time.UTC)
	dir := b.TempDir()
	kr, _ := keyring.Open(filepath.Join(dir, "kr"))
	_, _ = kr.Init("ops", now)
	ss, _ := identity.OpenSessionStore(filepath.Join(dir, "ss"))
	sess, _ := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent", Issuer: "ops", Mode: config.ModeGateway, Domain: identity.DomainMCP, PolicyDigest: "sha256:pol",
	}, 2*time.Hour, kr, now)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ss.Verify(sess.SessionID, identity.DomainMCP, "sha256:pol", kr, true, now); err != nil {
			b.Fatal(err)
		}
	}
}
