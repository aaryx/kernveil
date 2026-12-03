package audit

import (
	"context"
	"path/filepath"
	"testing"
)

func BenchmarkAuditVerify10000Records(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "bench-audit.jsonl")
	j, err := OpenJournal(path, nil)
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 10000; i++ {
		if _, err := j.Append(context.Background(), EventInput{
			SessionID:      "kvs-1122334455667788",
			ActionCategory: "mcp_tool_call",
			TargetIdentity: "fs/read",
			Decision:       "ALLOW",
			ReasonCode:     "OK",
			Outcome:        OutcomeSucceeded,
			Mode:           "enforce",
		}); err != nil {
			b.Fatal(err)
		}
	}
	_ = j.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		vr, err := VerifyFile(path)
		if err != nil || !vr.Valid || vr.RecordCount != 10000 {
			b.Fatalf("VerifyFile: vr=%+v err=%v", vr, err)
		}
	}
}
