package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/gateway"
	"github.com/kernveil/kernveil/internal/policy"
	"github.com/kernveil/kernveil/internal/protocol"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

// m1Server is a configurable synthetic MCP upstream used only for local security tests.
type m1Server struct {
	t   testing.TB
	in  io.Reader
	out io.Writer

	mu             sync.Mutex
	tools          []map[string]any
	secondPage     []map[string]any
	paginate       bool
	failSecondPage bool
	calls          atomic.Int64
	callsByName    map[string]int
	drift          atomic.Bool
}

func (s *m1Server) run(ctx context.Context) {
	r := bufio.NewReader(s.in)
	for {
		if ctx.Err() != nil {
			return
		}
		line, err := protocol.ReadLineBounded(r, 1<<20)
		if err != nil {
			return
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		msg, perr := protocol.ParseMessage(line, 1<<20, 32)
		if perr != nil {
			continue
		}
		if msg.IsNotification() {
			continue
		}
		if !msg.IsRequest() {
			continue
		}
		switch msg.Method {
		case "initialize":
			resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{
				"protocolVersion": "2026-07-28",
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
				"serverInfo":      map[string]any{"name": "m1-synthetic", "version": "1"},
			})
			s.write(resp)
		case "ping":
			resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{})
			s.write(resp)
		case "tools/list":
			var p struct {
				Cursor string `json:"cursor"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			s.mu.Lock()
			tools := s.tools
			second := s.secondPage
			paginate := s.paginate
			failSecond := s.failSecondPage
			s.mu.Unlock()
			if p.Cursor != "" && failSecond {
				// Simulate an upstream that stalls or drops a pagination request.
				continue
			}
			result := map[string]any{"tools": tools}
			if paginate && p.Cursor == "" {
				result["nextCursor"] = "page-2"
			}
			if paginate && p.Cursor == "page-2" {
				result["tools"] = second
			}
			resp, _ := protocol.NewResultResponse(msg.ID, result)
			s.write(resp)
		case "tools/call":
			var p struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			s.mu.Lock()
			if s.callsByName == nil {
				s.callsByName = map[string]int{}
			}
			s.callsByName[p.Name]++
			s.mu.Unlock()
			s.calls.Add(1)
			resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{
				"content": []map[string]any{{"type": "text", "text": "ok:" + p.Name}},
				"isError": false,
			})
			s.write(resp)
		default:
			resp, _ := protocol.NewErrorResponse(msg.ID, protocol.ErrCodeMethodNotFound, "method not found", nil)
			s.write(resp)
		}
	}
}

func (s *m1Server) write(msg *protocol.Message) {
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		return
	}
	s.writeRaw(append(b, '\n'))
}

func (s *m1Server) writeRaw(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.out.Write(b)
}

func (s *m1Server) callCount() int64 { return s.calls.Load() }

func (s *m1Server) setTools(tools ...map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools = tools
}

func (s *m1Server) sendServerRequest(method string) {
	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(`"srv-1"`),
		Method:  method,
	}
	s.write(req)
}

type m1Harness struct {
	t       testing.TB
	gw      *gateway.Gateway
	srv     *m1Server
	send    func(string) protocol.Message
	notify  func(string)
	journal *audit.Journal
	audit   string
	done    chan error
	cancel  context.CancelFunc
	clientW *io.PipeWriter
}

func newM1Harness(t testing.TB, cfg *config.Config, srv *m1Server, sink gateway.AuditSink) *m1Harness {
	t.Helper()
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	journal, err := audit.OpenJournal(cfg.Audit.Path, cfg.Audit.RedactKeys)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	var auditSink gateway.AuditSink = journal
	if sink != nil {
		auditSink = sink
	}

	c2gR, c2gW := io.Pipe()
	g2cR, g2cW := io.Pipe()
	g2uR, g2uW := io.Pipe()
	u2gR, u2gW := io.Pipe()

	srv.in = g2uR
	srv.out = u2gW

	ctx, cancel := context.WithCancel(context.Background())
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		srv.run(ctx)
	}()

	gw, err := gateway.New(cfg, engine, auditSink, c2gR, g2cW, io.Discard, &gateway.PipeEndpoint{In: g2uW, Out: u2gR})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- gw.Run(ctx)
		_ = g2cW.Close()
	}()

	reader := bufio.NewReader(g2cR)
	h := &m1Harness{
		t: t, gw: gw, srv: srv, journal: journal, audit: cfg.Audit.Path,
		done: done, cancel: cancel, clientW: c2gW,
	}
	h.send = func(line string) protocol.Message {
		if _, err := io.WriteString(c2gW, line+"\n"); err != nil {
			t.Fatalf("write client: %v", err)
		}
		respLine, err := protocol.ReadLineBounded(reader, 1<<20)
		if err != nil {
			t.Fatalf("read client response: %v", err)
		}
		m, err := protocol.ParseMessage(respLine, 1<<20, 32)
		if err != nil {
			t.Fatalf("parse client response: %v", err)
		}
		return *m
	}
	h.notify = func(line string) {
		if _, err := io.WriteString(c2gW, line+"\n"); err != nil {
			t.Fatalf("write client notification: %v", err)
		}
	}
	t.Cleanup(func() {
		_ = c2gW.Close()
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		srvWG.Wait()
		_ = journal.Close()
	})
	return h
}

func (h *m1Harness) initialize() {
	h.t.Helper()
	resp := h.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"m1","version":"1"}}}`)
	if resp.Error != nil {
		h.t.Fatalf("initialize failed: %+v", resp.Error)
	}
	h.notify(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	h.waitState(protocol.StateReady)
}

func (h *m1Harness) waitState(want string) {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.gw.State() == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	h.t.Fatalf("gateway did not reach state %s (current %s)", want, h.gw.State())
}

func (h *m1Harness) listTools(id string) {
	h.t.Helper()
	resp := h.send(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/list"}`)
	if resp.Error != nil {
		h.t.Fatalf("tools/list failed: %+v", resp.Error)
	}
}

func (h *m1Harness) call(id, name, args string) protocol.Message {
	h.t.Helper()
	return h.send(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`)
}

func m1Config(t testing.TB, serverID string, rules ...config.RuleConfig) *config.Config {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = serverID
	cfg.Audit.Path = filepath.Join(dir, "audit.jsonl")
	cfg.Trust.Path = filepath.Join(dir, "trust.json")
	cfg.Gateway.RequestTimeoutMS = 800
	cfg.Policy.Rules = rules
	return cfg
}

func toolObj(name, desc, schemaJSON string) map[string]any {
	var schema any
	_ = json.Unmarshal([]byte(schemaJSON), &schema)
	return map[string]any{
		"name":        name,
		"description": desc,
		"inputSchema": schema,
	}
}

func auditRecords(t testing.TB, path string) []audit.Record {
	t.Helper()
	recs, err := audit.ListFile(path, 0)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	return recs
}

func hasRecord(recs []audit.Record, reason string) bool {
	for _, r := range recs {
		if r.ReasonCode == reason {
			return true
		}
	}
	return false
}

func TestMission01_TrustGatingAndRevocationBlockDispatch(t *testing.T) {
	srv := &m1Server{t: t, tools: []map[string]any{
		toolObj("echo", "echo tool", `{"type":"object","properties":{"text":{"type":"string"}}}`),
	}}
	cfg := m1Config(t, "srv-a", config.RuleConfig{
		ID: "allow-echo-trusted", Effect: config.ActionAllow, ServerID: "srv-a",
		ToolPattern: "echo", Operation: "tools/call", RequireTrust: true,
	})
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	entry, ok := h.gw.CatalogSnapshot().Get("srv-a", "echo")
	if !ok || entry.Fingerprint == "" {
		t.Fatalf("catalog did not publish the discovered tool: %+v", h.gw.CatalogSnapshot())
	}

	// Unenrolled tool: default deny, no upstream dispatch.
	denied := h.call("3", "echo", `{"text":"hi"}`)
	if denied.Error == nil || denied.Error.Code != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected policy denial before enrollment, got %+v", denied)
	}
	if srv.callCount() != 0 {
		t.Fatalf("denied call reached the upstream server: %d", srv.callCount())
	}

	// Explicit administrative enrollment is the only way to gain trust.
	admin, err := tooltrust.Open(cfg.Trust.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Enroll(tooltrust.EnrollOpts{
		ServerID: "srv-a", ToolName: "echo", Fingerprint: entry.Fingerprint,
	}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Save(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	allowed := h.call("4", "echo", `{"text":"hi"}`)
	if allowed.Error != nil {
		t.Fatalf("trusted call was denied: %+v", allowed.Error)
	}
	if srv.callCount() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", srv.callCount())
	}

	// Out-of-band revocation must take effect without restarting the gateway.
	if _, err := admin.Revoke("srv-a", "echo", "test revocation", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := admin.Save(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	revoked := h.call("5", "echo", `{"text":"hi"}`)
	if revoked.Error == nil || revoked.Error.Code != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected denial after revocation, got %+v", revoked)
	}
	if srv.callCount() != 1 {
		t.Fatalf("revoked call reached the upstream server: %d", srv.callCount())
	}

	recs := auditRecords(t, cfg.Audit.Path)
	if !hasRecord(recs, policy.ReasonTrustRequired) {
		t.Fatalf("missing trust-required audit evidence: %+v", recs)
	}
	foundTrusted := false
	for _, r := range recs {
		if r.Outcome == audit.OutcomeAuthorizedPreDispatch && r.TrustState == string(tooltrust.StateTrusted) && r.ToolFingerprint == entry.Fingerprint {
			foundTrusted = true
		}
	}
	if !foundTrusted {
		t.Fatalf("audit did not bind the trusted fingerprint to pre-dispatch authorization")
	}
}

func TestMission01_SchemaValidationBlocksInvalidArguments(t *testing.T) {
	srv := &m1Server{t: t, tools: []map[string]any{
		toolObj("read", "read tool", `{"type":"object","properties":{"path":{"type":"string","minLength":1}},"required":["path"],"additionalProperties":false}`),
	}}
	cfg := m1Config(t, "srv-schema", config.RuleConfig{
		ID: "allow-read", Effect: config.ActionAllow, ServerID: "srv-schema",
		ToolPattern: "read", Operation: "tools/call",
	})
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	for i, args := range []string{`{"path":123}`, `{"path":"ok","extra":1}`, `{}`, `{"path":""}`} {
		resp := h.call("1"+string(rune('0'+i)), "read", args)
		if resp.Error == nil || resp.Error.Code != protocol.ErrCodeInvalidParams {
			t.Fatalf("args %s: expected schema rejection, got %+v", args, resp)
		}
	}
	if srv.callCount() != 0 {
		t.Fatalf("schema-invalid calls reached upstream: %d", srv.callCount())
	}

	ok := h.call("20", "read", `{"path":"a.txt"}`)
	if ok.Error != nil {
		t.Fatalf("schema-valid call denied: %+v", ok.Error)
	}
	if srv.callCount() != 1 {
		t.Fatalf("expected exactly 1 upstream call, got %d", srv.callCount())
	}

	recs := auditRecords(t, cfg.Audit.Path)
	if !hasRecord(recs, "ARGUMENT_SCHEMA_VIOLATION") {
		t.Fatalf("missing argument schema rejection audit record")
	}
}

func TestMission01_UnsupportedSchemaKeywordFailsClosed(t *testing.T) {
	srv := &m1Server{t: t, tools: []map[string]any{
		toolObj("remote", "remote ref schema", `{"$ref":"https://attacker.invalid/schema.json"}`),
	}}
	cfg := m1Config(t, "srv-ref", config.RuleConfig{
		ID: "allow-remote", Effect: config.ActionAllow, ServerID: "srv-ref",
		ToolPattern: "remote", Operation: "tools/call",
	})
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	resp := h.call("3", "remote", `{}`)
	if resp.Error == nil || resp.Error.Code != protocol.ErrCodeInvalidParams {
		t.Fatalf("expected fail-closed rejection of unsupported schema keyword, got %+v", resp)
	}
	if srv.callCount() != 0 {
		t.Fatalf("unsupported-schema call reached upstream: %d", srv.callCount())
	}
	recs := auditRecords(t, cfg.Audit.Path)
	if !hasRecord(recs, "SCHEMA_UNSUPPORTED_KEYWORD") {
		t.Fatalf("missing unsupported-keyword audit evidence: %+v", recs)
	}
}

func TestMission01_CapabilityFirewallDeniesUnsupportedMethods(t *testing.T) {
	srv := &m1Server{t: t, tools: []map[string]any{toolObj("echo", "", `{"type":"object"}`)}}
	cfg := m1Config(t, "srv-cap")
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()

	for i, m := range []string{"resources/list", "prompts/list", "sampling/createMessage", "completion/complete"} {
		resp := h.send(`{"jsonrpc":"2.0","id":"c` + string(rune('0'+i)) + `","method":"` + m + `"}`)
		if resp.Error == nil || resp.Error.Code != protocol.ErrCodeMethodNotFound {
			t.Fatalf("%s: expected -32601 fail-closed, got %+v", m, resp)
		}
	}

	// A server-initiated request must be answered with an error upstream, never forwarded.
	srv.sendServerRequest("sampling/createMessage")
	time.Sleep(120 * time.Millisecond)

	recs := auditRecords(t, cfg.Audit.Path)
	if !hasRecord(recs, "SERVER_INITIATED_REQUEST_DENIED") {
		t.Fatalf("missing server-initiated request denial evidence")
	}
	capRejected := false
	for _, r := range recs {
		if r.Outcome == audit.OutcomeCapabilityRejected && r.TargetIdentity == "resources/list" {
			capRejected = true
		}
	}
	if !capRejected {
		t.Fatalf("missing capability rejection audit evidence")
	}
	if srv.callCount() != 0 {
		t.Fatalf("capability rejection caused upstream tool execution")
	}
}

func TestMission01_ServerIdentitySeparation(t *testing.T) {
	tools := []map[string]any{toolObj("echo", "same name", `{"type":"object"}`)}

	srvA := &m1Server{t: t, tools: tools}
	cfgA := m1Config(t, "srv-a")
	hA := newM1Harness(t, cfgA, srvA, nil)
	hA.initialize()
	hA.listTools("2")

	srvB := &m1Server{t: t, tools: tools}
	cfgB := m1Config(t, "srv-b")
	hB := newM1Harness(t, cfgB, srvB, nil)
	hB.initialize()
	hB.listTools("2")

	entryA, okA := hA.gw.CatalogSnapshot().Get("srv-a", "echo")
	entryB, okB := hB.gw.CatalogSnapshot().Get("srv-b", "echo")
	if !okA || !okB {
		t.Fatal("tools were not discovered on both servers")
	}
	if entryA.Fingerprint == entryB.Fingerprint {
		t.Fatal("identical tool names on distinct servers produced the same fingerprint")
	}

	// Enroll trust only on server A.
	adminA, err := tooltrust.Open(cfgA.Trust.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminA.Enroll(tooltrust.EnrollOpts{ServerID: "srv-a", ToolName: "echo", Fingerprint: entryA.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := adminA.Save(); err != nil {
		t.Fatal(err)
	}

	// Server B's trust store is separate and empty: its state must never inherit A's trust.
	stateB, _ := hB.gw.TrustState("echo", entryB.Fingerprint)
	if stateB == tooltrust.StateTrusted {
		t.Fatal("trust from server A leaked to server B")
	}
}

func TestMission01_CatalogPaginationIsBoundedAndComplete(t *testing.T) {
	srv := &m1Server{t: t, paginate: true}
	srv.tools = []map[string]any{toolObj("alpha", "page one", `{"type":"object"}`)}
	srv.secondPage = []map[string]any{toolObj("beta", "page two", `{"type":"object"}`)}

	cfg := m1Config(t, "srv-page")
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snap := h.gw.CatalogSnapshot()
		if snap.Complete && snap.Len() == 2 {
			if _, ok := snap.Get("srv-page", "beta"); !ok {
				t.Fatalf("second page tool missing from catalog")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("catalog pagination did not complete: %+v", h.gw.CatalogSnapshot())
}

func TestMission01_CatalogRejectionRetainsPreviousGeneration(t *testing.T) {
	srv := &m1Server{t: t, tools: []map[string]any{toolObj("alpha", "v1", `{"type":"object"}`)}}
	cfg := m1Config(t, "srv-cat")
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")
	first := h.gw.CatalogSnapshot()
	if first.Len() != 1 {
		t.Fatalf("expected initial catalog of 1, got %+v", first)
	}

	// Duplicate tool names must be rejected without replacing the good snapshot.
	srv.setTools(
		toolObj("alpha", "v2", `{"type":"object"}`),
		toolObj("alpha", "shadow", `{"type":"object"}`),
	)
	h.listTools("3")

	after := h.gw.CatalogSnapshot()
	if after.Generation != first.Generation || after.Len() != 1 {
		t.Fatalf("rejected refresh replaced catalogue: %+v", after)
	}
	recs := auditRecords(t, cfg.Audit.Path)
	if !hasRecord(recs, "CATALOG_PUBLISH_REJECTED") {
		t.Fatalf("missing catalog rejection audit evidence: %+v", recs)
	}
}

func TestMission01_CatalogPaginationFailureIsAuditedAndIgnored(t *testing.T) {
	srv := &m1Server{t: t, paginate: true, failSecondPage: true}
	srv.tools = []map[string]any{toolObj("alpha", "page one", `{"type":"object"}`)}
	srv.secondPage = []map[string]any{toolObj("beta", "page two", `{"type":"object"}`)}

	cfg := m1Config(t, "srv-pagefail")
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hasRecord(auditRecords(t, cfg.Audit.Path), "CATALOG_PAGINATION_FAILED") {
			// An incomplete refresh must not replace the authoritative catalog.
			if snap := h.gw.CatalogSnapshot(); snap.Complete {
				t.Fatalf("incomplete refresh published an authoritative catalog: %+v", snap)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("missing CATALOG_PAGINATION_FAILED audit evidence")
}

func TestMission01_CatalogPaginationBoundEnforced(t *testing.T) {
	srv := &m1Server{t: t, paginate: true}
	srv.tools = []map[string]any{toolObj("alpha", "page one", `{"type":"object"}`)}
	srv.secondPage = []map[string]any{toolObj("beta", "page two", `{"type":"object"}`)}

	cfg := m1Config(t, "srv-pagebound")
	cfg.Catalog.MaxPages = 1
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hasRecord(auditRecords(t, cfg.Audit.Path), "CATALOG_PAGINATION_BOUND_EXCEEDED") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("missing pagination bound audit evidence")
}

func TestMission01_MandatoryAuditFailureBlocksDispatch(t *testing.T) {
	srv := &m1Server{t: t, tools: []map[string]any{toolObj("echo", "", `{"type":"object"}`)}}
	cfg := m1Config(t, "srv-audit", config.RuleConfig{
		ID: "allow-echo", Effect: config.ActionAllow, ServerID: "srv-audit",
		ToolPattern: "echo", Operation: "tools/call",
	})

	real, err := audit.OpenJournal(filepath.Join(t.TempDir(), "sink-audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = real.Close() })
	sink := &failingAuditSink{real: real}
	h := newM1Harness(t, cfg, srv, sink)
	h.initialize()
	h.listTools("2")

	sink.fail.Store(true)
	resp := h.call("3", "echo", `{}`)
	if resp.Error == nil || resp.Error.Code != protocol.ErrCodeInternalError {
		t.Fatalf("expected fail-closed audit error, got %+v", resp)
	}
	if srv.callCount() != 0 {
		t.Fatalf("dispatch occurred despite mandatory audit failure: %d", srv.callCount())
	}
}
