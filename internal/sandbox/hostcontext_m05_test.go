package sandbox

import (
	"path/filepath"
	"testing"
)

func TestValidateHostContextBlocksSnapshotAndRecoveryAccess(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "work")
	snapDir := filepath.Join(base, "snapshots")
	recDir := filepath.Join(base, "recovery")

	hc := ResolveHostContext(filepath.Join(base, "audit.jsonl"), filepath.Join(base, "state"), nil, nil, nil, nil).
		WithRecoveryStores(snapDir, recDir)

	profReadSnap := validProfile(t)
	profReadSnap.ReadRoots = append(profReadSnap.ReadRoots, snapDir)
	if err := ValidateHostContext(profReadSnap, hc); err == nil {
		t.Fatalf("expected HostContext to reject profile reading snapshot dir %s", snapDir)
	}

	profWriteRec := validProfile(t)
	profWriteRec.WorkDir = work
	profWriteRec.WriteRoots = []string{work, recDir}
	if err := ValidateHostContext(profWriteRec, hc); err == nil {
		t.Fatalf("expected HostContext to reject profile writing recovery dir %s", recDir)
	}
}
