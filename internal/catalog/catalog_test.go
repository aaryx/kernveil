package catalog_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/catalog"
)

func tool(name, desc, schemaJSON string) catalog.ToolDef {
	return catalog.ToolDef{Name: name, Description: desc, InputSchema: json.RawMessage(schemaJSON)}
}

func TestPublish_GenerationAndDeterministicOrdering(t *testing.T) {
	s := catalog.NewStore(catalog.Limits{MaxTools: 10})
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

	snap, err := s.Publish("srv", "2026-07-28", []catalog.ToolDef{
		tool("zeta", "z", `{"type":"object"}`),
		tool("alpha", "a", `{"type":"object"}`),
	}, true, now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Generation != 1 || !snap.Complete || snap.Len() != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.Entries[0].Name != "alpha" || snap.Entries[1].Name != "zeta" {
		t.Fatalf("catalog ordering not deterministic: %+v", snap.Entries)
	}
	e, ok := snap.Get("srv", "zeta")
	if !ok || e.Fingerprint == "" || e.ProfileVersion == "" {
		t.Fatalf("missing entry metadata: %+v", e)
	}
}

func TestPublish_DuplicateNamesRejectedAndPriorSnapshotRetained(t *testing.T) {
	s := catalog.NewStore(catalog.Limits{MaxTools: 10})
	now := time.Now().UTC()
	first, err := s.Publish("srv", "v", []catalog.ToolDef{tool("alpha", "a", `{}`)}, true, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Publish("srv", "v", []catalog.ToolDef{
		tool("alpha", "a", `{}`),
		tool("alpha", "shadow", `{"type":"object"}`),
	}, true, now)
	if err == nil {
		t.Fatal("expected duplicate tool rejection")
	}
	got := s.Snapshot()
	if got.Generation != first.Generation || got.Len() != 1 {
		t.Fatalf("rejected publish replaced the previous snapshot: %+v", got)
	}
}

func TestPublish_ResourceBounds(t *testing.T) {
	s := catalog.NewStore(catalog.Limits{MaxTools: 2, MaxSchemaBytes: 32, MaxDescriptionBytes: 4, MaxTotalBytes: 200})

	if _, err := s.Publish("srv", "v", []catalog.ToolDef{
		tool("a", "", `{}`), tool("b", "", `{}`), tool("c", "", `{}`),
	}, true, time.Now()); err == nil {
		t.Fatal("expected max_tools rejection")
	}
	if _, err := s.Publish("srv", "v", []catalog.ToolDef{
		tool("a", "", `{"type":"object","properties":{"x":{"type":"string"}}}`),
	}, true, time.Now()); err == nil {
		t.Fatal("expected max_schema_bytes rejection")
	}
	if _, err := s.Publish("srv", "v", []catalog.ToolDef{
		tool("a", "toolongdesc", `{}`),
	}, true, time.Now()); err == nil {
		t.Fatal("expected max_description_bytes rejection")
	}
}

func TestPublish_EmptyNameRejected(t *testing.T) {
	s := catalog.NewStore(catalog.Limits{})
	if _, err := s.Publish("srv", "v", []catalog.ToolDef{tool("  ", "", `{}`)}, true, time.Now()); err == nil {
		t.Fatal("expected empty name rejection")
	}
}

func TestDecodeToolsListResult_Strict(t *testing.T) {
	page, err := catalog.DecodeToolsListResult(json.RawMessage(`{
		"tools":[{"name":"a","description":"d","inputSchema":{"type":"object"}}],
		"nextCursor":"p2"
	}`), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Tools) != 1 || page.NextCursor != "p2" || page.Tools[0].Name != "a" {
		t.Fatalf("unexpected page: %+v", page)
	}
	if _, err := catalog.DecodeToolsListResult(json.RawMessage(`{"tools":[{"name":"a"},{"name":"b"},{"name":"c"}]}`), 2); err == nil {
		t.Fatal("expected page size bound rejection")
	}
	if _, err := catalog.DecodeToolsListResult(json.RawMessage(`{"tools":"nope"}`), 10); err == nil {
		t.Fatal("expected malformed tools list rejection")
	}
}

func TestSnapshot_IsImmutableAfterPublication(t *testing.T) {
	s := catalog.NewStore(catalog.Limits{})
	now := time.Now()
	snap, err := s.Publish("srv", "v", []catalog.ToolDef{tool("a", "d", `{}`)}, true, now)
	if err != nil {
		t.Fatal(err)
	}
	before := snap.Entries[0].Fingerprint
	// A new publish must not mutate the previously returned snapshot.
	if _, err := s.Publish("srv", "v", []catalog.ToolDef{tool("a", "changed", `{}`)}, true, now); err != nil {
		t.Fatal(err)
	}
	if snap.Entries[0].Fingerprint != before {
		t.Fatal("previously published snapshot was mutated")
	}
	cur, _ := s.Snapshot().Get("srv", "a")
	if cur.Fingerprint == before {
		t.Fatal("new generation did not change the fingerprint")
	}
}
