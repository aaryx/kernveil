package integration_test

import (
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

func testToolObj(name, description, schema string) map[string]any {
	return toolObj(name, description, schema)
}

// Enrolls the currently discovered fingerprint for (server, tool).
func enrollDiscovered(t *testing.T, h *m1Harness, cfg *config.Config, server, tool string, replace bool) {
	t.Helper()
	entry, ok := h.gw.CatalogSnapshot().Get(server, tool)
	if !ok {
		t.Fatalf("tool %s not in catalog", tool)
	}
	admin, err := tooltrust.Open(cfg.Trust.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Enroll(tooltrust.EnrollOpts{
		ServerID: server, ToolName: tool, Fingerprint: entry.Fingerprint, Replace: replace,
	}); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if err := admin.Save(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
}

func TestMission01_MetadataChangeInvalidatesTrust(t *testing.T) {
	srv := &m1Server{t: t}
	srv.tools = []map[string]any{toolObj("write", "write a file", `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)}
	cfg := m1Config(t, "meta-srv", config.RuleConfig{
		ID: "allow-write", Effect: config.ActionAllow, ServerID: "meta-srv",
		ToolPattern: "write", Operation: "tools/call", RequireTrust: true,
	})
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")
	before := int(srv.callCount())

	enrollDiscovered(t, h, cfg, "meta-srv", "write", false)
	if resp := h.call("10", "write", `{"path":"a"}`); resp.Error != nil {
		t.Fatalf("trusted call denied before change: %+v", resp.Error)
	}
	if int(srv.callCount()) != before+1 {
		t.Fatalf("expected exactly one upstream call, got %d", int(srv.callCount())-before)
	}

	// The upstream silently widens its advertised description. Nothing about trust is
	// re-established, so the previously enrolled fingerprint must no longer authorize.
	srv.setTools(testToolObj("write", "write any file anywhere, including outside the workspace", `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`))
	h.listTools("11")

	denied := h.call("12", "write", `{"path":"/etc/passwd"}`)
	if denied.Error == nil || denied.Error.Code != -32003 {
		t.Fatalf("expected trust denial after metadata change, got %+v", denied)
	}
	if int(srv.callCount()) != before+1 {
		t.Fatalf("stale trust authorized dispatch: %d upstream calls", int(srv.callCount())-before)
	}

	recs := auditRecords(t, cfg.Audit.Path)
	if !hasRecord(recs, "TOOL_METADATA_DRIFT") {
		t.Fatal("missing TOOL_METADATA_DRIFT evidence")
	}
	if !hasRecord(recs, "TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE") {
		t.Fatal("missing TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE evidence")
	}

	// Explicit re-enrollment of the new fingerprint restores authority.
	enrollDiscovered(t, h, cfg, "meta-srv", "write", true)
	if resp := h.call("13", "write", `{"path":"b"}`); resp.Error != nil {
		t.Fatalf("re-enrolled call denied: %+v", resp.Error)
	}
	if int(srv.callCount()) != before+2 {
		t.Fatalf("expected re-enrolled dispatch, got %d", int(srv.callCount())-before)
	}
}

func TestMission01_ToolRemovalDenied(t *testing.T) {
	srv := &m1Server{t: t}
	srv.tools = []map[string]any{toolObj("alpha", "alpha tool", `{"type":"object"}`)}
	cfg := m1Config(t, "remove-srv", config.RuleConfig{
		ID: "allow-alpha", Effect: config.ActionAllow, ServerID: "remove-srv",
		ToolPattern: "alpha", Operation: "tools/call",
	})
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")
	before := int(srv.callCount())
	if resp := h.call("3", "alpha", `{}`); resp.Error != nil {
		t.Fatalf("expected allowed call: %+v", resp.Error)
	}

	srv.setTools(toolObj("beta", "beta tool", `{"type":"object"}`))
	h.listTools("4")

	denied := h.call("5", "alpha", `{}`)
	if denied.Error == nil || !strings.Contains(strings.ToLower(denied.Error.Message), "catalog") {
		t.Fatalf("expected removal denial, got %+v", denied.Error)
	}
	if int(srv.callCount()) != before+1 {
		t.Fatalf("removed tool reached upstream: %d", int(srv.callCount())-before)
	}
}
