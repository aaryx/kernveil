package adversarial_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/snapshot"
	"github.com/kernveil/kernveil/internal/typosquat"
)

// TestAdversarial_ConcurrencyStressAndGoroutineLeakBounds verifies thread safety,
// cross-subsystem deterministic failure isolation, and bounded goroutine cleanup under load.
func TestAdversarial_ConcurrencyStressAndGoroutineLeakBounds(t *testing.T) {
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	now := time.Now().UTC()
	dir := t.TempDir()
	kr, err := keyring.Open(filepath.Join(dir, "id"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("ops-stress", now); err != nil {
		t.Fatal(err)
	}
	ss, err := identity.OpenSessionStore(filepath.Join(dir, "id"))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "agent-stress", Issuer: "ops-stress", Mode: config.ModeGateway,
		Domain: identity.DomainMCP, PolicyDigest: "sha256:pol-stress",
	}, time.Hour, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	app, err := approval.Open(filepath.Join(dir, "app"), 256)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(filepath.Join(dir, "audit", "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	svc := authorization.NewService(kr, ss, app, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return now }

	snapStore, err := snapshot.Open(filepath.Join(dir, "snaps"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(dir, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sample.txt"), []byte("stress\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	const iters = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				// 1. Concurrent session verification & bounded denial path.
				if err := svc.VerifySession(context.Background(), sess.SessionID, identity.DomainMCP, "sha256:pol-stress", "mcp_tool_call", config.ModeGateway); err != nil {
					errs <- err
					return
				}
				// 2. Concurrent typosquatting check under contention.
				rep := typosquat.Evaluate("pypi", fmt.Sprintf("reqeusts-%d", wid), typosquat.Options{ApprovedNames: []string{"internal-core"}})
				if !rep.Checked {
					errs <- fmt.Errorf("typosquat did not mark Checked=true")
					return
				}
				// 3. Concurrent audit append with redaction.
				if _, err := j.Append(context.Background(), audit.EventInput{
					SessionID: sess.SessionID, ActionCategory: "stress_probe",
					TargetIdentity: fmt.Sprintf("worker-%d-%d", wid, i),
					Decision:       "ALLOW", Outcome: audit.OutcomeSucceeded,
					Metadata: map[string]any{"api_token": "super-secret-value"},
				}); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}

	// Parallel single-use claim contention test under stress.
	act := capabilitytoken.ActionSpec{
		Domain: identity.DomainMCP, SessionID: sess.SessionID,
		PolicyDigest: "sha256:pol-stress", ServerID: "srv", ToolName: "write",
	}
	req, err := app.CreateRequest(approval.CreateInput{
		Principal: "agent-stress", SessionID: sess.SessionID, Domain: identity.DomainMCP,
		TargetSummary: "srv/write", Action: act,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := app.Approve(req.RequestID, "ops-stress", "", "reviewer", "kernveil-mcp", "stress", 5*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}

	var claimWG sync.WaitGroup
	var winMu sync.Mutex
	wins := 0
	for c := 0; c < 12; c++ {
		claimWG.Add(1)
		go func() {
			defer claimWG.Done()
			dec, _ := svc.AuthorizeAction(context.Background(), authorization.ActionRequest{
				Domain: identity.DomainMCP, Principal: "agent-stress", SessionID: sess.SessionID,
				PolicyDigest: "sha256:pol-stress", Mode: config.ModeGateway,
				TargetSummary: "srv/write", ToolName: "write", RequireApproval: true,
				ApprovalID: req.RequestID, CapabilityToken: &tok, Action: act,
			})
			if dec.Authorized {
				winMu.Lock()
				wins++
				winMu.Unlock()
			}
		}()
	}

	if _, err := snapStore.Create(snapshot.CreateInput{TargetRoot: ws, SessionID: sess.SessionID, Now: now}); err != nil {
		t.Fatal(err)
	}

	claimWG.Wait()
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("stress worker error: %v", e)
	}
	if wins != 1 {
		t.Fatalf("single-use race failed under contention: want 1 win, got %d", wins)
	}

	_ = j.Close()
	if vr, err := audit.VerifyFile(filepath.Join(dir, "audit", "audit.jsonl")); err != nil || !vr.Valid {
		t.Fatalf("audit chain broken after stress: vr=%+v err=%v", vr, err)
	}

	// Bounded goroutine cleanup check (allow minor background runtime pool delta).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		t.Fatalf("potential goroutine leak detected: base=%d after=%d", baseGoroutines, after)
	}
}
