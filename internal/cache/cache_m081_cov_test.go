package cache

import (
	"os"
	"strings"
	"testing"
)

func TestCache_M081_CorruptOversizedAndStrictJSONGet(t *testing.T) {
	c, err := Open(t.TempDir(), Options{MaxEntryBytes: 128})
	if err != nil {
		t.Fatal(err)
	}
	k := Key{Ecosystem: "pypi", RegistryID: "pypi.org", Name: "requests", Version: "2.31.0"}
	if _, state := c.Get(k); state != StateMissing {
		t.Fatalf("expected StateMissing, got %s", state)
	}
	// Oversized file -> StateCorrupt.
	p := c.pathFor(k)
	_ = os.WriteFile(p, []byte(strings.Repeat("a", 256)), 0o600)
	if _, state := c.Get(k); state != StateCorrupt {
		t.Fatalf("expected StateCorrupt on oversized file, got %s", state)
	}
	// Duplicate JSON key -> StateCorrupt.
	_ = os.WriteFile(p, []byte(`{"schema_version":1,"schema_version":1}`), 0o600)
	if _, state := c.Get(k); state != StateCorrupt {
		t.Fatalf("expected StateCorrupt on duplicate JSON keys, got %s", state)
	}
}
