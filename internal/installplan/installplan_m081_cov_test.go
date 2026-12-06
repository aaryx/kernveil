package installplan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallPlan_M081_LoadWriteAndDecodeErrors(t *testing.T) {
	tmp := t.TempDir()

	if _, err := LoadFile(tmp); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected directory error from LoadFile, got %v", err)
	}
	if _, err := LoadFile(filepath.Join(tmp, "missing.json")); err == nil {
		t.Fatal("expected missing file error from LoadFile")
	}
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if err := WriteFile(filepath.Join(blocker, "plan.json"), Plan{}); err == nil {
		t.Fatal("expected WriteFile error when schema/parent invalid")
	}
	if _, err := Decode([]byte("{bad")); err == nil {
		t.Fatal("expected Decode error on malformed JSON")
	}
}
