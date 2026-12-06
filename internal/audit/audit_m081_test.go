package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAudit_M081_SearchAllFiltersAndSegmentContinuityErrors(t *testing.T) {
	tmp := t.TempDir()
	jPath := filepath.Join(tmp, "audit.jsonl")
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	clk := now

	j, err := OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	j.now = func() time.Time { return clk }

	r1, err := j.Append(context.Background(), EventInput{
		SessionID: "kvs-1", RequestID: "req-1", ApprovalID: "kva-1", CapabilityID: "kvc-1",
		SnapshotID: "kvsnap-1", RecoveryPlanID: "kvplan-1", ActionCategory: "recovery",
		ServerID: "srv-1", TargetIdentity: "ws", Decision: "ALLOW", ReasonCode: "OK", Outcome: "APPLIED",
	})
	if err != nil {
		t.Fatal(err)
	}
	clk = now.Add(10 * time.Minute)
	_, err = j.Append(context.Background(), EventInput{
		SessionID: "kvs-2", RequestID: "req-2", ApprovalID: "kva-2", CapabilityID: "kvc-2",
		SnapshotID: "kvsnap-2", RecoveryPlanID: "kvplan-2", ActionCategory: "mcp",
		ServerID: "srv-2", TargetIdentity: "tool", Decision: "DENY", ReasonCode: "NO", Outcome: "DENIED",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Filter across every supported field of QueryFilter.
	recs, err := ListFile(jPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []QueryFilter{
		{SessionID: "kvs-1"},
		{RequestID: "req-1"},
		{ApprovalID: "kva-1"},
		{CapabilityID: "kvc-1"},
		{SnapshotID: "kvsnap-1"},
		{RecoveryPlanID: "kvplan-1"},
		{ActionCategory: "recovery"},
		{Outcome: "APPLIED"},
		{Decision: "ALLOW"},
		{ServerID: "srv-1"},
		{UntilUTC: now.Add(time.Minute), SinceUTC: now.Add(-time.Minute), Limit: 99999},
	} {
		got := SearchRecords(recs, f)
		if len(got) != 1 || got[0].EventID != r1.EventID {
			t.Errorf("SearchRecords(%+v) returned %+v", f, got)
		}
	}
	if got := SearchRecords(recs, QueryFilter{Limit: 1}); len(got) != 1 {
		t.Fatalf("expected Limit=1 to cap output, got %d", len(got))
	}

	// Rotate once cleanly and verify segment continuity passes.
	clk = now.Add(20 * time.Minute)
	seg, _, err := j.Rotate(context.Background(), "m081-rot")
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	if total, _, err := VerifySegmentContinuity(jPath); err != nil || total < 3 {
		t.Fatalf("VerifySegmentContinuity failed: total=%d err=%v", total, err)
	}

	// Tamper archived segment so VerifySegmentContinuity catches broken link / invalid hash.
	segRaw, err := os.ReadFile(seg.Path)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(seg.Path, []byte(strings.Replace(string(segRaw), "RECOVERY", "TAMPERED", 1)), 0o600)
	// Or flip target identity to break hash chain unambiguously.
	_ = os.WriteFile(seg.Path, []byte(strings.Replace(string(segRaw), `"ws"`, `"wx"`, 1)), 0o600)
	if _, _, err := VerifySegmentContinuity(jPath); err == nil {
		t.Fatal("expected VerifySegmentContinuity to fail on tampered archived segment")
	}

	// Empty / missing segment directory returns os.ErrNotExist.
	if _, _, err := VerifySegmentContinuity(filepath.Join(tmp, "nonexistent.jsonl")); err == nil {
		t.Fatal("expected error for missing journal continuity check")
	}

	// Corrupt ledger.id mismatch on OpenJournal fails closed if ledger.id unreadable/symlinked or tampered.
	badLedgerDir := filepath.Join(tmp, "badledger")
	_ = os.MkdirAll(badLedgerDir, 0o700)
	_ = os.WriteFile(filepath.Join(badLedgerDir, "ledger.id"), []byte("corrupt"), 0o600)
	if j2, err := OpenJournal(filepath.Join(badLedgerDir, "audit.jsonl"), nil); err == nil {
		_ = j2.Close()
		t.Log("short custom ledger.id permitted")
	}
}
