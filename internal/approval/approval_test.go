package approval_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/keyring"
)

func setupApprovalHarness(t *testing.T, maxPending int) (*keyring.Store, *approval.Store, string, string, time.Time) {
	t.Helper()
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	krDir := filepath.Join(t.TempDir(), "keyring")
	appDir := filepath.Join(t.TempDir(), "approvals")
	kr, err := keyring.Open(krDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}
	store, err := approval.Open(appDir, maxPending)
	if err != nil {
		t.Fatal(err)
	}
	return kr, store, krDir, appDir, now
}

func makeMCPInput(sessionID string, args map[string]any) approval.CreateInput {
	return approval.CreateInput{
		Principal:     "agent-worker",
		SessionID:     sessionID,
		Domain:        capabilitytoken.DomainMCP,
		TargetSummary: "fs-mcp/write_file",
		PolicyVersion: "1.0",
		Action: capabilitytoken.ActionSpec{
			Domain:       capabilitytoken.DomainMCP,
			SessionID:    sessionID,
			PolicyDigest: "sha256:pol-abc",
			ServerID:     "fs-mcp",
			ToolName:     "write_file",
			Args:         args,
		},
		RedactedArgsSummary: map[string]string{"path": "[redacted]"},
		ConfinementSummary:  "landlock+seccomp",
		SecurityImpactNote:  "writes workspace config",
		TTL:                 10 * time.Minute,
	}
}

func TestApprovalLifecycleApproveClaimAndOutcome(t *testing.T) {
	kr, store, _, _, now := setupApprovalHarness(t, 16)
	args := map[string]any{"path": "/workspace/out.txt", "data": "hello"}
	req, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", args), now)
	if err != nil {
		t.Fatalf("CreateRequest failed: %v", err)
	}
	if req.Status != approval.StatusPending {
		t.Fatalf("expected PENDING, got %s", req.Status)
	}
	if req.ActionSpec.Args != nil {
		t.Fatalf("expected raw Args scrubbed from persisted ApprovalRequest")
	}

	// Self-approval must fail closed.
	if _, _, err := store.Approve(req.RequestID, "local-operator", "", "agent-worker", "kernveil-mcp", "nope", 2*time.Minute, kr, now); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("expected ErrSelfApproval, got %v", err)
	}

	// Claim while PENDING must fail closed.
	expect := approval.ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience:     "kernveil-mcp",
			SessionID:    "kvs-111111111111111111111111",
			Domain:       capabilitytoken.DomainMCP,
			ServerID:     "fs-mcp",
			ToolName:     "write_file",
			PolicyDigest: "sha256:pol-abc",
			Action: capabilitytoken.ActionSpec{
				Domain:       capabilitytoken.DomainMCP,
				SessionID:    "kvs-111111111111111111111111",
				PolicyDigest: "sha256:pol-abc",
				ServerID:     "fs-mcp",
				ToolName:     "write_file",
				Args:         args,
			},
		},
	}
	if _, _, err := store.ClaimSingleUse(req.RequestID, nil, expect, kr, now.Add(time.Second)); !errors.Is(err, approval.ErrPending) {
		t.Fatalf("expected ErrPending, got %v", err)
	}

	// Approve by independent operator.
	approved, tok, err := store.Approve(req.RequestID, "local-operator", "", "human-alice", "kernveil-mcp", "ok once", 2*time.Minute, kr, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	if approved.Status != approval.StatusApproved || approved.CapabilityID != tok.CapabilityID {
		t.Fatalf("unexpected approved state: %+v", approved)
	}

	// Safe inspection APIs must redact signed bearer token.
	gotRedacted, err := store.Get(req.RequestID, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if gotRedacted.CapabilityToken != nil {
		t.Fatalf("expected Store.Get to strip signed CapabilityToken")
	}

	// Argument drift must fail BEFORE claiming the tombstone!
	drifted := expect
	drifted.Expect.Action.Args = map[string]any{"path": "/etc/passwd", "data": "pwn"}
	if _, _, err := store.ClaimSingleUse(req.RequestID, nil, drifted, kr, now.Add(3*time.Second)); !errors.Is(err, capabilitytoken.ErrActionMismatch) {
		t.Fatalf("expected ErrActionMismatch on drifted args, got %v", err)
	}

	// Exact claim succeeds ONCE.
	receipt, claimed, err := store.ClaimSingleUse(req.RequestID, nil, expect, kr, now.Add(4*time.Second))
	if err != nil {
		t.Fatalf("ClaimSingleUse failed: %v", err)
	}
	if claimed.Status != approval.StatusClaimed || receipt.CapabilityID != tok.CapabilityID {
		t.Fatalf("unexpected claimed result: status=%s cap=%s", claimed.Status, receipt.CapabilityID)
	}

	// Replay after claim must fail closed.
	if _, _, err := store.ClaimSingleUse(req.RequestID, &tok, expect, kr, now.Add(5*time.Second)); !errors.Is(err, approval.ErrAlreadyConsumed) {
		t.Fatalf("expected ErrAlreadyConsumed on replay, got %v", err)
	}

	// Recording OUTCOME_UNKNOWN must never reopen grant for replay.
	finished, err := store.RecordOutcome(receipt, approval.StatusOutcomeUnknown, "upstream timeout", now.Add(6*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if finished.Status != approval.StatusOutcomeUnknown {
		t.Fatalf("expected OUTCOME_UNKNOWN, got %s", finished.Status)
	}
	if _, _, err := store.ClaimSingleUse(req.RequestID, &tok, expect, kr, now.Add(7*time.Second)); !errors.Is(err, approval.ErrAlreadyConsumed) {
		t.Fatalf("expected ErrAlreadyConsumed after OUTCOME_UNKNOWN, got %v", err)
	}
}

func TestApprovalQueueFloodDenyRevokeExpiryAndClockRollback(t *testing.T) {
	kr, store, _, appDir, now := setupApprovalHarness(t, 2)
	r1, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", map[string]any{"k": 1}), now)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", map[string]any{"k": 2}), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", map[string]any{"k": 3}), now); !errors.Is(err, approval.ErrFloodLimit) {
		t.Fatalf("expected ErrFloodLimit at 3rd pending request, got %v", err)
	}

	// Deny frees a slot in pending queue and prevents subsequent ClaimSingleUse.
	denied, err := store.Deny(r1.RequestID, "human-bob", "unsafe", now.Add(time.Second))
	if err != nil || denied.Status != approval.StatusDenied {
		t.Fatalf("Deny failed: %v", err)
	}
	r3, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", map[string]any{"k": 3}), now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("expected pending slot freed after deny: %v", err)
	}

	// Approve r2, then revoke it and verify claim fails closed.
	_, _, err = store.Approve(r2.RequestID, "local-operator", "", "human-alice", "kernveil-mcp", "temp ok", 5*time.Minute, kr, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeTarget("approval", r2.RequestID, "human-alice", "changed mind", now.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	expect := approval.ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience:     "kernveil-mcp",
			SessionID:    "kvs-111111111111111111111111",
			Domain:       capabilitytoken.DomainMCP,
			ServerID:     "fs-mcp",
			ToolName:     "write_file",
			PolicyDigest: "sha256:pol-abc",
			Action: capabilitytoken.ActionSpec{
				Domain:       capabilitytoken.DomainMCP,
				SessionID:    "kvs-111111111111111111111111",
				PolicyDigest: "sha256:pol-abc",
				ServerID:     "fs-mcp",
				ToolName:     "write_file",
				Args:         map[string]any{"k": 2},
			},
		},
	}
	if _, _, err := store.ClaimSingleUse(r2.RequestID, nil, expect, kr, now.Add(5*time.Second)); !errors.Is(err, approval.ErrRevoked) {
		t.Fatalf("expected ErrRevoked, got %v", err)
	}

	// Expiry check on r3.
	if _, _, err := store.Approve(r3.RequestID, "local-operator", "", "human-alice", "kernveil-mcp", "ok", 5*time.Minute, kr, now.Add(20*time.Minute)); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("expected ErrExpired after request TTL, got %v", err)
	}

	// Clock rollback detection > 5s.
	if _, err := store.Get(r3.RequestID, now.Add(-10*time.Minute)); !errors.Is(err, approval.ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback when wall clock moves backwards, got %v", err)
	}

	// Corrupt revocations file fails closed.
	if err := os.WriteFile(filepath.Join(appDir, "revocations.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rev, err := store.IsRevoked(r3.RequestID, "", "", "", ""); err == nil || !rev {
		t.Fatalf("expected corrupt revocations.json to fail closed, got rev=%v err=%v", rev, err)
	}
}

func TestApprovalGoroutineContentionOnceOnly(t *testing.T) {
	kr, store, _, _, now := setupApprovalHarness(t, 16)
	args := map[string]any{"target": "db-migrate"}
	req, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", args), now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = store.Approve(req.RequestID, "local-operator", "", "human-alice", "kernveil-mcp", "ok", 5*time.Minute, kr, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	expect := approval.ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience:     "kernveil-mcp",
			SessionID:    "kvs-111111111111111111111111",
			Domain:       capabilitytoken.DomainMCP,
			ServerID:     "fs-mcp",
			ToolName:     "write_file",
			PolicyDigest: "sha256:pol-abc",
			Action: capabilitytoken.ActionSpec{
				Domain:       capabilitytoken.DomainMCP,
				SessionID:    "kvs-111111111111111111111111",
				PolicyDigest: "sha256:pol-abc",
				ServerID:     "fs-mcp",
				ToolName:     "write_file",
				Args:         args,
			},
		},
	}

	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	var winners atomic.Int32
	var alreadyConsumed atomic.Int32
	var otherErrors atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, err := store.ClaimSingleUse(req.RequestID, nil, expect, kr, now.Add(2*time.Second))
			if err == nil {
				winners.Add(1)
			} else if errors.Is(err, approval.ErrAlreadyConsumed) {
				alreadyConsumed.Add(1)
			} else {
				otherErrors.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if winners.Load() != 1 || alreadyConsumed.Load() != workers-1 || otherErrors.Load() != 0 {
		t.Fatalf("expected exactly 1 winner and %d ErrAlreadyConsumed, got winners=%d consumed=%d other=%d",
			workers-1, winners.Load(), alreadyConsumed.Load(), otherErrors.Load())
	}
}

func TestApprovalClaimHelperProcess(t *testing.T) {
	if os.Getenv("KERNVEIL_TEST_CLAIM_HELPER") != "1" {
		return
	}
	krDir := os.Getenv("KERNVEIL_KR_DIR")
	appDir := os.Getenv("KERNVEIL_APP_DIR")
	reqID := os.Getenv("KERNVEIL_REQ_ID")
	kr, err := keyring.Open(krDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open keyring: %v\n", err)
		os.Exit(2)
	}
	store, err := approval.Open(appDir, 64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open approval store: %v\n", err)
		os.Exit(2)
	}
	now := time.Date(2026, 5, 1, 10, 0, 10, 0, time.UTC)
	expect := approval.ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience:     "kernveil-mcp",
			SessionID:    "kvs-111111111111111111111111",
			Domain:       capabilitytoken.DomainMCP,
			ServerID:     "fs-mcp",
			ToolName:     "write_file",
			PolicyDigest: "sha256:pol-abc",
			Action: capabilitytoken.ActionSpec{
				Domain:       capabilitytoken.DomainMCP,
				SessionID:    "kvs-111111111111111111111111",
				PolicyDigest: "sha256:pol-abc",
				ServerID:     "fs-mcp",
				ToolName:     "write_file",
				Args:         map[string]any{"x": "multiproc"},
			},
		},
	}
	receipt, _, err := store.ClaimSingleUse(reqID, nil, expect, kr, now)
	if err == nil {
		raw, _ := json.Marshal(receipt)
		fmt.Printf("CLAIMED:%s\n", string(raw))
		os.Exit(0)
	}
	if errors.Is(err, approval.ErrAlreadyConsumed) {
		fmt.Println("ALREADY_CONSUMED")
		os.Exit(10)
	}
	fmt.Fprintf(os.Stderr, "unexpected claim error: %v\n", err)
	os.Exit(3)
}

func TestClaimSingleUseCrossProcessOnceOnly(t *testing.T) {
	kr, store, krDir, appDir, now := setupApprovalHarness(t, 16)
	args := map[string]any{"x": "multiproc"}
	req, err := store.CreateRequest(makeMCPInput("kvs-111111111111111111111111", args), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Approve(req.RequestID, "local-operator", "", "human-alice", "kernveil-mcp", "ok", 5*time.Minute, kr, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	const procs = 10
	type procResult struct {
		code int
		out  string
	}
	results := make([]procResult, procs)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < procs; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestApprovalClaimHelperProcess$")
			cmd.Env = append(os.Environ(),
				"KERNVEIL_TEST_CLAIM_HELPER=1",
				"KERNVEIL_KR_DIR="+krDir,
				"KERNVEIL_APP_DIR="+appDir,
				"KERNVEIL_REQ_ID="+req.RequestID,
			)
			<-start
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				} else {
					code = -1
				}
			}
			results[idx] = procResult{code: code, out: string(out)}
		}(i)
	}
	close(start)
	wg.Wait()

	winners := 0
	consumed := 0
	for i, r := range results {
		switch r.code {
		case 0:
			winners++
		case 10:
			consumed++
		default:
			t.Fatalf("worker %d failed unexpectedly code=%d out=%q", i, r.code, r.out)
		}
	}
	if winners != 1 || consumed != procs-1 {
		t.Fatalf("cross-process claim failed single-use guarantee: winners=%d consumed=%d", winners, consumed)
	}
}
