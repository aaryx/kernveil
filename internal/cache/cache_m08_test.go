package cache_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/cache"
)

func TestCache_Mission08_RootValidationVerifyAndEviction(t *testing.T) {
	if _, err := cache.Open("", cache.Options{}); err == nil {
		t.Fatal("expected Open empty dir error")
	}

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "reg-cache")
	c, err := cache.Open(dir, cache.Options{
		TTL:           5 * time.Minute,
		NegativeTTL:   time.Minute,
		StaleWindow:   -time.Second,
		MaxEntries:    2,
		MaxEntryBytes: 128,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !strings.HasSuffix(c.Root(), "reg-cache") {
		t.Fatalf("unexpected cache.Root() %q", c.Root())
	}

	// Put input validation rejections.
	if err := c.Put(cache.Entry{}); err == nil {
		t.Fatal("expected error for missing key fields")
	}
	if err := c.Put(cache.Entry{Key: cache.Key{Ecosystem: "npm", Name: "pkg"}, Outcome: "BOGUS"}); err == nil {
		t.Fatal("expected error for invalid outcome")
	}
	if err := c.Put(cache.Entry{Key: cache.Key{Ecosystem: "npm", Name: "pkg"}, Outcome: cache.OutcomeVerifiedResponse, Metadata: make([]byte, 200)}); err == nil {
		t.Fatal("expected error when metadata exceeds MaxEntryBytes")
	}

	// Insert 3 entries with MaxEntries=2 to trigger deterministic eviction.
	for i, name := range []string{"alpha", "beta", "gamma"} {
		now = now.Add(time.Duration(i) * time.Second)
		err := c.Put(cache.Entry{
			Key:      cache.Key{Ecosystem: "npm", RegistryID: "npmjs", Name: name, Version: "1.0.0"},
			Outcome:  cache.OutcomeVerifiedResponse,
			Metadata: json.RawMessage(`{"ok":true}`),
		})
		if err != nil {
			t.Fatalf("Put %s failed: %v", name, err)
		}
	}
	vr, err := c.Verify()
	if err != nil || !vr.Valid || vr.Checked != 2 {
		t.Fatalf("expected Verify valid with 2 post-eviction entries, got %+v err=%v", vr, err)
	}

	// Tamper digest and add a stray JSON file with key/path mismatch.
	entries, _ := os.ReadDir(c.Root())
	if len(entries) > 0 {
		first := filepath.Join(c.Root(), entries[0].Name())
		_ = os.WriteFile(first, []byte(`{"schema_version":1,"entry_digest":"bad"}`), 0o600)
	}
	vrBad, err := c.Verify()
	if err != nil || vrBad.Valid || len(vrBad.Invalid) == 0 {
		t.Fatalf("expected Verify to flag tampered entry, got %+v err=%v", vrBad, err)
	}
}
