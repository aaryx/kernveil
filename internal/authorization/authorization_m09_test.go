package authorization_test

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
	"github.com/aaryx/kernveil/internal/policy"
)

func setupAuthzFixture(t *testing.T, now time.Time) (*keyring.Store, *identity.SessionStore, *approval.Store, *audit.Journal, identity.SessionIdentity, *authorization.Service) {
	t.Helper()
	dir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(dir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}
	sessStore, err := identity.OpenSessionStore(filepath.Join(dir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessStore.CreateSession(identity.SessionIdentity{
		Principal:    "agent-mcp",
		Issuer:       "local-operator",
		Mode:         config.ModeGateway,
		Domain:       identity.DomainMCP,
		PolicyDigest: "sha256:pol-m09",
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	appStore, err := approval.Open(filepath.Join(dir, "approvals"), 32)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })

	svc := authorization.NewService(kr, sessStore, appStore, journal)
	svc.RequireSession = true
	return kr, sessStore, appStore, journal, sess, svc
}

func TestMission09_ConcurrentSingleUseContentionAndBoundaryRejections(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	kr, _, appStore, _, sess, svc := setupAuthzFixture(t, now)
	clock := now
	var clockMu sync.Mutex
	svc.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}

	baseReq := authorization.ActionRequest{
		Domain:          capabilitytoken.DomainMCP,
		Principal:       "agent-mcp",
		SessionID:       sess.SessionID,
		Audience:        "kernveil-mcp",
		ActionCategory:  "mcp_tool_call",
		ServerID:        "srv",
		TargetSummary:   "srv/deploy",
		ToolName:        "deploy",
		ToolFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PolicyVersion:   "1",
		PolicyDigest:    "sha256:pol-m09",
		Mode:            config.ModeGateway,
		RequireApproval: true,
		Action: capabilitytoken.ActionSpec{
			Domain:          capabilitytoken.DomainMCP,
			SessionID:       sess.SessionID,
			PolicyDigest:    "sha256:pol-m09",
			ServerID:        "srv",
			ToolName:        "deploy",
			ToolFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Args:            map[string]any{"env": "staging"},
		},
	}

	// 1. Create & approve single-use grant.
	dPending, err := svc.AuthorizeAction(context.Background(), baseReq)
	if err != nil || dPending.ReasonCode != policy.ReasonApprovalRequired {
		t.Fatalf("expected PENDING approval request, got %+v err=%v", dPending, err)
	}
	clock = now.Add(time.Second)
	_, _, err = appStore.Approve(dPending.ApprovalID, "local-operator", "", "human-reviewer", "kernveil-mcp", "ok", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Race 16 concurrent goroutines on the exact same grant -> strictly 1 winner!
	clock = now.Add(2 * time.Second)
	reqClaim := baseReq
	reqClaim.ApprovalID = dPending.ApprovalID
	var wins atomic.Int32
	var replayDenials atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			d, err := svc.AuthorizeAction(context.Background(), reqClaim)
			if err == nil && d.Authorized {
				wins.Add(1)
			} else if d.ReasonCode == policy.ReasonApprovalAlreadyConsumed {
				replayDenials.Add(1)
			} else {
				t.Errorf("unexpected contender outcome: %+v err=%v", d, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || replayDenials.Load() != 15 {
		t.Fatalf("expected exactly 1 win and 15 replay denials, got wins=%d denials=%d", wins.Load(), replayDenials.Load())
	}

	// 3. Policy digest change mid-session invalidates existing approval fail-closed.
	rPolicy, _ := svc.AuthorizeAction(context.Background(), baseReq)
	clock = now.Add(3 * time.Second)
	_, _, err = appStore.Approve(rPolicy.ApprovalID, "local-operator", "", "human-reviewer", "kernveil-mcp", "ok", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}
	badPol := baseReq
	badPol.ApprovalID = rPolicy.ApprovalID
	badPol.PolicyDigest = "sha256:changed-policy"
	dPol, err := svc.AuthorizeAction(context.Background(), badPol)
	if err == nil || dPol.Authorized || dPol.ReasonCode != policy.ReasonApprovalPolicyChanged {
		t.Fatalf("expected APPROVAL_POLICY_CHANGED on policy digest mismatch, got %+v err=%v", dPol, err)
	}

	// 4. Tampered argument digest against same approval fails APPROVAL_SCOPE_MISMATCH.
	clock = now.Add(4 * time.Second)
	badArg := baseReq
	badArg.ApprovalID = rPolicy.ApprovalID
	badArg.Action.Args = map[string]any{"env": "prod"}
	dArg, err := svc.AuthorizeAction(context.Background(), badArg)
	if err == nil || dArg.Authorized || dArg.ReasonCode != policy.ReasonApprovalScopeMismatch {
		t.Fatalf("expected APPROVAL_SCOPE_MISMATCH on arg tampering, got %+v err=%v", dArg, err)
	}

	// 5. Mid-session revocation of approval blocks dispatch fail-closed.
	clock = now.Add(5 * time.Second)
	if err := appStore.RevokeTarget("approval", rPolicy.ApprovalID, "compromised-session", "human-reviewer", clock); err != nil {
		t.Fatal(err)
	}
	clock = now.Add(6 * time.Second)
	validAfterRevoke := baseReq
	validAfterRevoke.ApprovalID = rPolicy.ApprovalID
	dRev, err := svc.AuthorizeAction(context.Background(), validAfterRevoke)
	if err == nil || dRev.Authorized || dRev.ReasonCode != policy.ReasonApprovalRevoked {
		t.Fatalf("expected APPROVAL_REVOKED after mid-session revocation, got %+v err=%v", dRev, err)
	}

	// 6. Clock rollback beyond tolerance triggers fail-closed denial.
	clockMu.Lock()
	clock = now.Add(-10 * time.Minute)
	clockMu.Unlock()
	dClock, err := svc.AuthorizeAction(context.Background(), baseReq)
	if err == nil || dClock.Authorized || dClock.ReasonCode != policy.ReasonApprovalExpired {
		t.Fatalf("expected APPROVAL_EXPIRED on clock rollback, got %+v err=%v", dClock, err)
	}

	// 7. Mid-session session revocation rejects even non-approval session checks.
	clockMu.Lock()
	clock = now.Add(7 * time.Second)
	clockMu.Unlock()
	if err := appStore.RevokeTarget("session", sess.SessionID, "admin-kill", "human-reviewer", clock); err != nil {
		t.Fatal(err)
	}
	if err := svc.VerifySession(context.Background(), sess.SessionID, identity.DomainMCP, "sha256:pol-m09", "mcp_tool_call", config.ModeGateway); err == nil {
		t.Fatal("expected VerifySession failure after session revocation")
	}
}
