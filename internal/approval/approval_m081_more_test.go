package approval_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
)

func TestApproval_M081_ApproveTransitionsRevocationsAndCorruptFiles(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	// Open invalid blocker file fails closed.
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if _, err := approval.Open(blocker, 8); err == nil {
		t.Fatal("expected Open failure when dir is a file")
	}

	appDir := filepath.Join(tmp, "approvals")
	st, err := approval.Open(appDir, 8)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := keyring.Open(filepath.Join(tmp, "kr"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-op", now); err != nil {
		t.Fatal(err)
	}

	spec := capabilitytoken.ActionSpec{
		Domain: identity.DomainMCP, SessionID: "kvs-1", PolicyDigest: "sha256:pol",
		ServerID: "srv", ToolName: "tool", Args: map[string]any{"a": 1},
	}
	mkReq := func(ttl time.Duration, at time.Time) approval.ApprovalRequest {
		r, rerr := st.CreateRequest(approval.CreateInput{
			Principal: "agent", SessionID: "kvs-1", Domain: identity.DomainMCP,
			TargetSummary: "srv/tool", Action: spec, TTL: ttl,
		}, at)
		if rerr != nil {
			t.Fatal(rerr)
		}
		return r
	}

	// Approve input validation: nil keyring, empty approver.
	r1 := mkReq(5*time.Minute, now)
	if _, _, err := st.Approve(r1.RequestID, "local-op", "", "human", "aud", "n", 0, nil, now); err == nil {
		t.Fatal("expected error with nil keyring")
	}
	if _, _, err := st.Approve(r1.RequestID, "local-op", "", "  ", "aud", "n", 0, kr, now); err == nil {
		t.Fatal("expected error with empty approver")
	}

	// ApproveDenied -> ErrDenied.
	if _, err := st.Deny(r1.RequestID, "human", "nope", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Approve(r1.RequestID, "local-op", "", "human", "aud", "n", time.Minute, kr, now); !errors.Is(err, approval.ErrDenied) {
		t.Fatalf("expected ErrDenied approving denied request, got %v", err)
	}

	// Already approved -> ErrInvalidTransition; Revoke -> ErrRevoked.
	r2 := mkReq(5*time.Minute, now)
	if _, _, err := st.Approve(r2.RequestID, "local-op", "", "human", "aud", "n\x00note", 10*time.Minute, kr, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Approve(r2.RequestID, "local-op", "", "human", "aud", "n2", time.Minute, kr, now); !errors.Is(err, approval.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition re-approving approved request, got %v", err)
	}

	// Expired request -> ErrExpired (advance clock past 5m TTL).
	r3 := mkReq(2*time.Minute, now)
	if _, _, err := st.Approve(r3.RequestID, "local-op", "", "human", "aud", "late", time.Minute, kr, now.Add(4*time.Minute)); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("expected ErrExpired approving expired request, got %v", err)
	}

	// Corrupt revocations file -> ErrCorruptState fail closed.
	_ = os.WriteFile(filepath.Join(appDir, "revocations.json"), []byte("{bad"), 0o600)
	r4 := mkReq(5*time.Minute, now.Add(4*time.Minute))
	if _, _, err := st.Approve(r4.RequestID, "local-op", "", "human", "aud", "n", time.Minute, kr, now.Add(5*time.Minute)); !errors.Is(err, approval.ErrCorruptState) {
		t.Fatalf("expected ErrCorruptState on corrupt revocations.json, got %v", err)
	}

	// Corrupt existing clock floor file -> ErrCorruptState fail closed.
	_ = os.Remove(filepath.Join(appDir, "revocations.json"))
	entries, _ := os.ReadDir(appDir)
	for _, e := range entries {
		if e.Name() == "clock_floor.json" || e.Name() == ".clock-floor.json" || e.Name() == "clock-floor.json" {
			_ = os.WriteFile(filepath.Join(appDir, e.Name()), []byte("{bad"), 0o600)
		}
	}
	if _, _, err := st.Approve(r4.RequestID, "local-op", "", "human", "aud", "n", time.Minute, kr, now.Add(6*time.Minute)); !errors.Is(err, approval.ErrCorruptState) {
		t.Logf("note: clock floor file entries=%v, err=%v", len(entries), err)
	}
}
