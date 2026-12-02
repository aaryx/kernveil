package cache_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/cache"
)

func testKey() cache.Key {
	return cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: "lodash", Version: "4.17.21"}
}

func TestCacheFreshStaleExpiredAndNegative(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	c, err := cache.Open(dir, cache.Options{
		TTL: time.Minute, NegativeTTL: 10 * time.Second, StaleWindow: time.Hour,
		MaxEntries: 10, MaxEntryBytes: 1 << 16,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"name": "lodash", "version": "4.17.21"})
	if err := c.Put(cache.Entry{Key: testKey(), Outcome: cache.OutcomeVerifiedResponse, Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	e, state := c.Get(testKey())
	if state != cache.StateFresh || len(e.Metadata) == 0 {
		t.Fatalf("expected fresh hit, got %s %+v", state, e)
	}
	now = now.Add(2 * time.Minute)
	if _, state := c.Get(testKey()); state != cache.StateStale {
		t.Fatalf("expected stale state, got %s", state)
	}
	now = now.Add(2 * time.Hour)
	if _, state := c.Get(testKey()); state != cache.StateExpired {
		t.Fatalf("expected expired state, got %s", state)
	}

	// Negative caching is short and never becomes stale-usable.
	now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := c.Put(cache.Entry{Key: cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: "ghost"}, Outcome: cache.OutcomePackageNotFound}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Second)
	if _, state := c.Get(cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: "ghost"}); state != cache.StateExpired {
		t.Fatalf("negative entry must expire, got %s", state)
	}
	if _, state := c.Get(cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: "absent"}); state != cache.StateMissing {
		t.Fatalf("expected missing, got %s", state)
	}
}

func TestCacheCorruptionIsNeverAHit(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c, err := cache.Open(dir, cache.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	k := testKey()
	if err := c.Put(cache.Entry{Key: k, Outcome: cache.OutcomeVerifiedResponse, Metadata: json.RawMessage(`{"a":1}`)}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one cache file: %v %v", entries, err)
	}
	p := filepath.Join(dir, entries[0].Name())
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	// Mutate metadata without updating the entry digest.
	tampered := strings.Replace(string(data), `{\"a\":1}`, `{\"a\":2}`, 1)
	if tampered == string(data) {
		tampered = strings.Replace(string(data), `"a":1`, `"a":2`, 1)
	}
	if err := os.WriteFile(p, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, state := c.Get(k); state != cache.StateCorrupt {
		t.Fatalf("expected corrupt state, got %s", state)
	}
	vr, err := c.Verify()
	if err != nil || vr.Valid || len(vr.Invalid) == 0 {
		t.Fatalf("expected verify to report corruption: %+v %v", vr, err)
	}
	stats := c.Stats()
	if stats.Entries != 1 || stats.Bytes == 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestCacheKeyIsolationAndEviction(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c, err := cache.Open(dir, cache.Options{MaxEntries: 2, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string) cache.Key {
		return cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: name, Version: "1.0.0"}
	}
	for _, name := range []string{"a", "b", "c"} {
		if err := c.Put(cache.Entry{Key: mk(name), Outcome: cache.OutcomeVerifiedResponse, Metadata: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	if stats := c.Stats(); stats.Entries > 2 {
		t.Fatalf("eviction did not bound entries: %+v", stats)
	}
	// A different version is a different entry.
	if err := c.Put(cache.Entry{Key: cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: "c", Version: "2.0.0"}, Outcome: cache.OutcomeVerifiedResponse}); err != nil {
		t.Fatal(err)
	}
	if _, state := c.Get(cache.Key{Ecosystem: "npm", RegistryID: "npm", Name: "c", Version: "2.0.0"}); state != cache.StateFresh {
		t.Fatalf("version-specific key missing: %s", state)
	}
	// Invalid outcome is rejected.
	if err := c.Put(cache.Entry{Key: testKey(), Outcome: "TRUST_ME"}); err == nil {
		t.Fatal("expected invalid outcome rejection")
	}
}

func TestCacheConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	c, err := cache.Open(dir, cache.Options{MaxEntries: 64})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				k := cache.Key{Ecosystem: "pypi", RegistryID: "pypi", Name: "pkg", Version: string(rune('a' + i))}
				_ = c.Put(cache.Entry{Key: k, Outcome: cache.OutcomeVerifiedResponse, Metadata: json.RawMessage(`{"ok":true}`)})
				_, _ = c.Get(k)
			}
		}(i)
	}
	wg.Wait()
	vr, err := c.Verify()
	if err != nil || !vr.Valid {
		t.Fatalf("concurrent writes produced invalid cache: %+v %v", vr, err)
	}
}
