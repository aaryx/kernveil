package safefs

import (
	"path/filepath"
	"testing"
)

func TestSafeFS_M081_SyncParentDirAndExclusiveWrite(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "ex.txt")
	if err := WriteExclusiveFile(p, []byte("hello"), 0o600, true); err != nil {
		t.Fatalf("WriteExclusiveFile initial failed: %v", err)
	}
	if err := WriteExclusiveFile(p, []byte("dup"), 0o600, true); err == nil {
		t.Fatal("expected error writing duplicate exclusive file")
	}
	if err := SyncParentDir(tmp); err != nil {
		t.Fatalf("SyncParentDir failed: %v", err)
	}
}
