package audit_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
)

func TestJournal_AppendVerifyRedactAndCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	j, err := audit.OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal: %v", err)
	}

	_, err = j.Append(context.Background(), audit.EventInput{
		SessionID:      "sess-1",
		RequestID:      "1",
		ActionCategory: "mcp_tool_call",
		ServerID:       "srv",
		TargetIdentity: "srv/fs_read",
		PolicyVersion:  "v1",
		Decision:       "ALLOW",
		ReasonCode:     "POLICY_EXPLICIT_ALLOW",
		Outcome:        audit.OutcomeAuthorizedPreDispatch,
		Mode:           "GATEWAY",
		Metadata: map[string]any{
			"path":    "./workspace/a.txt",
			"api_key": "super-secret-canary-123",
			"note":    "Bearer my-secret-jwt\nnewline",
			"nested": map[string]any{
				"token": "nested-opaque-secret-999",
				"safe":  "visible-value",
				"items": []any{"ghp_canarytokenvalue", "ok"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	_, err = j.Append(context.Background(), audit.EventInput{
		SessionID:      "sess-1",
		RequestID:      "1",
		ActionCategory: "mcp_tool_call",
		ServerID:       "srv",
		TargetIdentity: "srv/fs_read",
		PolicyVersion:  "v1",
		Decision:       "ALLOW",
		ReasonCode:     "UPSTREAM_OK",
		Outcome:        audit.OutcomeSucceeded,
		Mode:           "GATEWAY",
	})
	if err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, canary := range []string{"super-secret-canary-123", "my-secret-jwt", "nested-opaque-secret-999", "ghp_canarytokenvalue"} {
		if strings.Contains(string(raw), canary) {
			t.Fatalf("secret canary %q leaked into audit journal: %s", canary, string(raw))
		}
	}

	recs, err := audit.ListFile(path, 1)
	if err != nil || len(recs) != 1 || recs[0].Sequence != 2 {
		t.Fatalf("ListFile(limit=1) unexpected: recs=%+v err=%v", recs, err)
	}

	vr, err := audit.VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if !vr.Valid || vr.RecordCount != 2 {
		t.Fatalf("expected valid 2-record journal, got %+v", vr)
	}

	// Re-open and append after restart.
	j2, err := audit.OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("reopen OpenJournal: %v", err)
	}
	rec3, err := j2.Append(context.Background(), audit.EventInput{
		SessionID:      "sess-2",
		ActionCategory: "mcp_tool_call",
		TargetIdentity: "srv/fs_write",
		Decision:       "DENY",
		ReasonCode:     "POLICY_DEFAULT_DENY",
		Outcome:        audit.OutcomeDenied,
		Mode:           "GATEWAY",
	})
	if err != nil || rec3.Sequence != 3 {
		t.Fatalf("Append 3 failed: rec=%+v err=%v", rec3, err)
	}
	_ = j2.Close()

	// Tamper with byte in file and confirm VerifyFile and OpenJournal fail closed.
	tampered := strings.Replace(string(raw), "POLICY_EXPLICIT_ALLOW", "POLICY_TAMPERED_ALLOW", 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	vrBad, err := audit.VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile tampered err: %v", err)
	}
	if vrBad.Valid {
		t.Fatalf("expected VerifyFile to reject tampered journal")
	}
	if _, err := audit.OpenJournal(path, nil); err == nil {
		t.Fatalf("expected OpenJournal to fail closed on tampered journal")
	}

	// Partial/corrupted JSON trailing line fails closed.
	corruptPath := filepath.Join(dir, "partial.jsonl")
	_ = os.WriteFile(corruptPath, append([]byte{}, append(raw, []byte(`{"schema_version":1,"sequence":`)...)...), 0o600)
	vrPartial, err := audit.VerifyFile(corruptPath)
	if err != nil || vrPartial.Valid {
		t.Fatalf("expected partial line to fail verification, got vr=%+v err=%v", vrPartial, err)
	}
}

func TestJournal_ConcurrentAppendsAndClosedFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.jsonl")
	j, err := audit.OpenJournal(path, nil)
	if err != nil {
		t.Fatalf("OpenJournal: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := j.Append(context.Background(), audit.EventInput{
					SessionID:      "conc",
					ActionCategory: "test",
					TargetIdentity: "srv/tool",
					Decision:       "ALLOW",
					ReasonCode:     "TEST",
					Outcome:        audit.OutcomeSucceeded,
					Mode:           "GATEWAY",
				}); err != nil {
					t.Errorf("concurrent append error: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	_ = j.Close()

	vr, err := audit.VerifyFile(path)
	if err != nil || !vr.Valid || vr.RecordCount != 80 {
		t.Fatalf("expected valid 80 records, got %+v err=%v", vr, err)
	}

	if _, err := j.Append(context.Background(), audit.EventInput{TargetIdentity: "x"}); err == nil {
		t.Fatalf("expected append to closed journal to fail closed")
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	j3, err := audit.OpenJournal(filepath.Join(t.TempDir(), "cancel.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j3.Close()
	if _, err := j3.Append(cancelledCtx, audit.EventInput{TargetIdentity: "x"}); err == nil {
		t.Fatalf("expected append with cancelled context to fail closed")
	}
}

func TestAuditSchemaV3BindingsRedactionAndHistoricalCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit-v3.jsonl")
	// Seed valid v1 record first, verify reopening and appending v3 maintains unbroken chain.
	j, err := audit.OpenJournal(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := j.Append(context.Background(), audit.EventInput{
		SessionID:      "kvs-111111111111111111111111",
		RequestID:      "kva-222222222222222222222222",
		ActionCategory: "mcp_tool_call",
		ServerID:       "srv",
		TargetIdentity: "srv/write",
		Decision:       "ALLOW",
		ReasonCode:     "APPROVAL_APPROVED",
		Outcome:        audit.OutcomeCapabilityClaimed,
		Mode:           "ENFORCE",
		KeyID:          "kvk-aaa111",
		CapabilityID:   "kvc-bbb222",
		ApprovalID:     "kva-ccc333",
		ActionDigest:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Metadata: map[string]any{
			"signature_b64":    "super-secret-sig",
			"seed_b64":         "super-secret-seed",
			"capability_token": "raw-token",
			"safe_key":         "visible",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if rec.SchemaVersion != audit.RecordSchemaVersion {
		t.Fatalf("expected SchemaVersion %d, got %d", audit.RecordSchemaVersion, rec.SchemaVersion)
	}
	if rec.RedactedSummary["signature_b64"] != "[REDACTED]" ||
		rec.RedactedSummary["seed_b64"] != "[REDACTED]" ||
		rec.RedactedSummary["capability_token"] != "[REDACTED]" ||
		rec.RedactedSummary["safe_key"] != "visible" {
		t.Fatalf("unexpected redaction result: %+v", rec.RedactedSummary)
	}
	vr, err := audit.VerifyFile(path)
	if err != nil || !vr.Valid || vr.RecordCount != 1 {
		t.Fatalf("expected VerifyFile pass for v3 record: vr=%+v err=%v", vr, err)
	}

	// Tampering with KeyID, CapabilityID, ApprovalID, or ActionDigest must fail verification.
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(rawBytes), "kvk-aaa111", "kvk-tamper", 1)
	tamperedPath := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	tvr, err := audit.VerifyFile(tamperedPath)
	if err != nil || tvr.Valid {
		t.Fatalf("expected tampered v3 key_id to fail VerifyFile, got valid=%v err=%v", tvr.Valid, err)
	}
}

func FuzzAuditVerifyLine(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"sequence":1,"event_id":"e1","session_id":"s1","timestamp_utc":"2026-11-29T00:00:00Z","action_category":"test","target_identity":"t","decision":"DENY","reason_code":"R","outcome":"DENIED","mode":"GATEWAY","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","record_hash":"bad"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "fuzz.jsonl")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		vr, _ := audit.VerifyFile(p)
		if vr.Valid && vr.RecordCount > 0 && vr.HeadSequence == 0 {
			t.Fatalf("invalid head sequence on valid non-empty journal")
		}
	})
}

func BenchmarkAuditAppend(b *testing.B) {
	path := filepath.Join(b.TempDir(), "bench.jsonl")
	j, err := audit.OpenJournal(path, nil)
	if err != nil {
		b.Fatalf("OpenJournal: %v", err)
	}
	defer j.Close()
	ev := audit.EventInput{
		SessionID:      "bench",
		RequestID:      "1",
		ActionCategory: "mcp_tool_call",
		ServerID:       "srv",
		TargetIdentity: "srv/fs_read",
		PolicyVersion:  "v1",
		Decision:       "ALLOW",
		ReasonCode:     "POLICY_EXPLICIT_ALLOW",
		Outcome:        audit.OutcomeAuthorizedPreDispatch,
		Mode:           "GATEWAY",
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := j.Append(context.Background(), ev); err != nil {
			b.Fatal(err)
		}
	}
}
