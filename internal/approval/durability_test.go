package approval

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/capabilitytoken"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

func TestDurabilityCorruptClaimTombstoneFailsClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 16)
	if err != nil {
		t.Fatalf("Open approval store: %v", err)
	}
	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open keyring: %v", err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	krec, err := kr.Init("local-authority", now)
	if err != nil {
		t.Fatalf("Init keyring: %v", err)
	}

	action := capabilitytoken.ActionSpec{
		Domain:       identity.DomainMCP,
		SessionID:    "kvs-1122334455667788",
		PolicyDigest: "sha256:pol1",
		ServerID:     "fs",
		ToolName:     "write_file",
		Args:         map[string]any{"path": "a.txt"},
	}
	rec, err := st.CreateRequest(CreateInput{
		Principal:      "agent-1",
		SessionID:      action.SessionID,
		Domain:         identity.DomainMCP,
		TargetSummary:  "fs/write_file",
		PolicyVersion:  "v1",
		RequestedScope: "fs/write_file",
		TTL:            10 * time.Minute,
		Action:         action,
	}, now)
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	approved, capTok, err := st.Approve(rec.RequestID, "local-authority", krec.KeyID, "reviewer", "supervisor", "ok", 5*time.Minute, kr, now.Add(time.Second))
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	// Simulate crash leaving 0-byte claim tombstone on disk.
	cPath, err := st.claimPath(approved.CapabilityID)
	if err != nil {
		t.Fatalf("claimPath: %v", err)
	}
	if err := os.MkdirAll(st.claimsDir(), 0o700); err != nil {
		t.Fatalf("MkdirAll claims: %v", err)
	}
	if err := os.WriteFile(cPath, nil, 0o600); err != nil {
		t.Fatalf("write corrupt 0-byte claim file: %v", err)
	}

	// InspectClaim must report ErrCorruptState; ClaimSingleUse must fail closed with ErrAlreadyConsumed.
	if _, err := st.InspectClaim(approved.CapabilityID); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("expected ErrCorruptState from InspectClaim on 0-byte file, got %v", err)
	}
	_, _, err = st.ClaimSingleUse(approved.RequestID, &capTok, ClaimExpectation{
		Expect: capabilitytoken.VerifyExpectation{
			Audience:     "supervisor",
			SessionID:    action.SessionID,
			Domain:       identity.DomainMCP,
			PolicyDigest: "sha256:pol1",
			ServerID:     "fs",
			ToolName:     "write_file",
			Action:       action,
		},
	}, kr, now.Add(2*time.Second))
	if !errors.Is(err, ErrAlreadyConsumed) {
		t.Fatalf("expected ErrAlreadyConsumed over corrupt claim tombstone, got %v", err)
	}
}

func TestDurabilityMissingClockFloorStillDetectsRollback(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 16)
	if err != nil {
		t.Fatalf("Open approval store: %v", err)
	}
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	_, err = st.CreateRequest(CreateInput{
		Principal:      "agent-1",
		SessionID:      "kvs-1122334455667788",
		Domain:         identity.DomainMCP,
		TargetSummary:  "fs/write_file",
		RequestedScope: "fs/write_file",
		TTL:            10 * time.Minute,
		Action: capabilitytoken.ActionSpec{
			Domain:       identity.DomainMCP,
			SessionID:    "kvs-1122334455667788",
			PolicyDigest: "sha256:pol1",
			ServerID:     "fs",
			ToolName:     "write_file",
		},
	}, t0)
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}

	// Simulate deletion/tampering of clock-floor.json while request records exist.
	if err := os.Remove(st.clockFloorPath()); err != nil {
		t.Fatalf("Remove clock-floor.json: %v", err)
	}
	_, err = st.CreateRequest(CreateInput{
		Principal:      "agent-1",
		SessionID:      "kvs-1122334455667788",
		Domain:         identity.DomainMCP,
		TargetSummary:  "fs/write_file",
		RequestedScope: "fs/write_file",
		TTL:            10 * time.Minute,
		Action: capabilitytoken.ActionSpec{
			Domain:       identity.DomainMCP,
			SessionID:    "kvs-1122334455667788",
			PolicyDigest: "sha256:pol1",
			ServerID:     "fs",
			ToolName:     "write_file",
		},
	}, t0.Add(-5*time.Minute))
	if !errors.Is(err, ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback even after clock-floor.json deleted, got %v", err)
	}
}

func TestClaimSingleUseVsRevokeConcurrencyInvariant(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, 16)
	if err != nil {
		t.Fatalf("Open approval store: %v", err)
	}
	kr, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open keyring: %v", err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	krec, err := kr.Init("local-authority", now)
	if err != nil {
		t.Fatalf("Init keyring: %v", err)
	}

	action := capabilitytoken.ActionSpec{
		Domain:       identity.DomainMCP,
		SessionID:    "kvs-1122334455667788",
		PolicyDigest: "sha256:pol1",
		ServerID:     "fs",
		ToolName:     "write_file",
		Args:         map[string]any{"path": "a.txt"},
	}
	rec, err := st.CreateRequest(CreateInput{
		Principal:      "agent-1",
		SessionID:      action.SessionID,
		Domain:         identity.DomainMCP,
		TargetSummary:  "fs/write_file",
		RequestedScope: "fs/write_file",
		TTL:            10 * time.Minute,
		Action:         action,
	}, now)
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	approved, capTok, err := st.Approve(rec.RequestID, "local-authority", krec.KeyID, "reviewer", "supervisor", "ok", 5*time.Minute, kr, now.Add(time.Second))
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	var claimErr, revokeErr error
	start := make(chan struct{})
	go func() {
		defer wg.Done()
		<-start
		_, _, claimErr = st.ClaimSingleUse(approved.RequestID, &capTok, ClaimExpectation{
			Expect: capabilitytoken.VerifyExpectation{
				Audience:     "supervisor",
				SessionID:    action.SessionID,
				Domain:       identity.DomainMCP,
				PolicyDigest: "sha256:pol1",
				ServerID:     "fs",
				ToolName:     "write_file",
				Action:       action,
			},
		}, kr, now.Add(2*time.Second))
	}()
	go func() {
		defer wg.Done()
		<-start
		revokeErr = st.RevokeTarget("approval", approved.RequestID, "reviewer", "emergency stop", now.Add(2*time.Second))
	}()
	close(start)
	wg.Wait()

	if revokeErr != nil {
		t.Fatalf("RevokeTarget failed: %v", revokeErr)
	}
	// Because ClaimSingleUse holds the store lock across verification AND tombstone creation,
	// either ClaimSingleUse serialized BEFORE RevokeTarget (nil error + CLAIMED state updated)
	// OR AFTER RevokeTarget (ErrRevoked + zero tombstone written).
	if claimErr != nil && !errors.Is(claimErr, ErrRevoked) {
		t.Fatalf("unexpected ClaimSingleUse error during concurrent RevokeTarget: %v", claimErr)
	}
	if errors.Is(claimErr, ErrRevoked) {
		if _, err := st.InspectClaim(approved.CapabilityID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("revoked claim must NOT leave a claim tombstone behind, got %v", err)
		}
	}
}
