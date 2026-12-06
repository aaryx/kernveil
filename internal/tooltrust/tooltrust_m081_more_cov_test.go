package tooltrust

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestToolTrust_M081_LiveReloadCorruptionBranches(t *testing.T) {
	p := filepath.Join(t.TempDir(), "trust.json")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	fp := strings.Repeat("a", 64)
	if _, err := st.Enroll(EnrollOpts{ServerID: "srv", ToolName: "echo", Fingerprint: fp, Now: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}

	// Corrupt underlying file and ensure Check detects broken state on reload (diff size -> reload).
	_ = os.WriteFile(p, []byte("{bad-json\n\n"), 0o600)
	if st2, err := Open(p); err == nil {
		t.Fatalf("expected Open failure on corrupt JSON, got %+v", st2)
	}

	// Reload on existing open Store after external disk corruption:
	for _, payload := range []string{
		"{bad-reload-payload-with-different-length",
		`{"schema_version":999,"records":[]}`,
		`{"schema_version":1,"digest":"sha256:` + strings.Repeat("0", 64) + `","records":[]}`,
	} {
		// Create clean store and overwrite file before Check triggers reload.
		sp := filepath.Join(t.TempDir(), "t2.json")
		s2, err := Open(sp)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s2.Enroll(EnrollOpts{ServerID: "srv", ToolName: "echo", Fingerprint: fp, Now: time.Now().UTC()})
		_ = os.WriteFile(sp, []byte(payload), 0o600)
		if state, _ := s2.Evaluate("srv", "echo", fp); state != StateUnavailable {
			t.Fatalf("expected StateUnavailable on reloaded corrupt store (%s), got %s", payload, state)
		}
	}
	_ = json.Valid(nil)
}
