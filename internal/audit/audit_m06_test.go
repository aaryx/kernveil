package audit_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
)

func TestAudit_RotateSearchHeadPathAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(path, []string{"custom_secret"})
	if err != nil {
		t.Fatal(err)
	}
	if j.Path() != path {
		t.Fatalf("unexpected journal path %q", j.Path())
	}
	_, _ = j.Append(t.Context(), audit.EventInput{
		SessionID: "sess-a", ActionCategory: "mcp_tool_call",
		TargetIdentity: "echo", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded,
		Metadata: map[string]any{"custom_secret": "do-not-leak"},
	})
	if seq, hash := j.Head(); seq != 1 || hash == "" {
		t.Fatalf("unexpected head seq=%d hash=%q", seq, hash)
	}

	recs, err := audit.SearchFile(path, audit.QueryFilter{SessionID: "sess-a", Decision: "ALLOW", Limit: 10})
	if err != nil || len(recs) != 1 {
		t.Fatalf("SearchFile failed: recs=%d err=%v", len(recs), err)
	}
	filtered := audit.SearchRecords(recs, audit.QueryFilter{ActionCategory: "other"})
	if len(filtered) != 0 {
		t.Fatalf("expected 0 unmatched records, got %d", len(filtered))
	}

	sum, cont, err := j.Rotate(t.Context(), "manual_m06")
	if err != nil || sum.RecordCount == 0 || cont.Outcome != audit.OutcomeJournalRotated {
		t.Fatalf("Rotate failed: sum=%+v cont=%+v err=%v", sum, cont, err)
	}
	_ = j.Close()

	if vr, err := audit.VerifyFile(sum.Path); err != nil || !vr.Valid {
		t.Fatalf("archived rotated segment invalid: vr=%+v err=%v", vr, err)
	}
	if vr, err := audit.VerifyFile(path); err != nil || !vr.Valid {
		t.Fatalf("new continuation journal invalid: vr=%+v err=%v", vr, err)
	}
}

func TestAudit_ChainSpliceWithValidSelfHashRejected(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.jsonl")
	pathB := filepath.Join(dir, "b.jsonl")

	ja, err := audit.OpenJournal(pathA, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ja.Append(t.Context(), audit.EventInput{SessionID: "a", ActionCategory: "mcp_tool_call", TargetIdentity: "t1", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded})
	_ = ja.Close()

	jb, err := audit.OpenJournal(pathB, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = jb.Append(t.Context(), audit.EventInput{SessionID: "b", ActionCategory: "mcp_tool_call", TargetIdentity: "t1", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded})
	_, _ = jb.Append(t.Context(), audit.EventInput{SessionID: "b", ActionCategory: "mcp_tool_call", TargetIdentity: "t2", Decision: "ALLOW", Outcome: audit.OutcomeSucceeded})
	_ = jb.Close()

	rawA, _ := os.ReadFile(pathA)
	rawB, _ := os.ReadFile(pathB)
	linesB := strings.Split(strings.TrimSpace(string(rawB)), "\n")
	if len(linesB) != 2 {
		t.Fatalf("expected 2 lines in journal B, got %d", len(linesB))
	}
	// Splice record 2 from journal B onto record 1 of journal A: RecordHash and Sequence=2 are valid,
	// ONLY PrevHash points to journal B's genesis record instead of journal A's.
	splicedPath := filepath.Join(dir, "spliced.jsonl")
	if err := os.WriteFile(splicedPath, append(rawA, []byte(linesB[1]+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	vr, verr := audit.VerifyFile(splicedPath)
	if verr == nil && vr.Valid {
		t.Fatalf("expected chain splice with valid self-hash to fail prev_hash verification: %+v", vr)
	}
}
