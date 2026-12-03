package snapshot

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func seedBenchmarkTree(b *testing.B, count int) string {
	b.Helper()
	ws := b.TempDir()
	for i := 0; i < count; i++ {
		sub := filepath.Join(ws, fmt.Sprintf("dir-%02d", i%10))
		if err := os.MkdirAll(sub, 0o700); err != nil {
			b.Fatal(err)
		}
		p := filepath.Join(sub, fmt.Sprintf("file-%05d.txt", i))
		if err := os.WriteFile(p, []byte("kernveil-benchmark-payload\n"), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	return ws
}

func benchmarkSnapshotCreate(b *testing.B, count int) {
	ws := seedBenchmarkTree(b, count)
	store, err := Open(filepath.Join(b.TempDir(), "snapshots"))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := store.Create(CreateInput{
			TargetRoot: ws,
			Limits:     Limits{MaxFiles: count + 64},
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSnapshotCreate100(b *testing.B)   { benchmarkSnapshotCreate(b, 100) }
func BenchmarkSnapshotCreate1000(b *testing.B)  { benchmarkSnapshotCreate(b, 1000) }
func BenchmarkSnapshotCreate10000(b *testing.B) { benchmarkSnapshotCreate(b, 10000) }
