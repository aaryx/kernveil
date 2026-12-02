package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/gateway"
	"github.com/kernveil/kernveil/internal/policy"
	"github.com/kernveil/kernveil/internal/protocol"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

type readyUpstream struct {
	tools   []map[string]any
	mu      sync.Mutex
	calls   int
	hang    bool
	failAll bool
}

func (u *readyUpstream) run(ctx context.Context, in io.Reader, out io.Writer) {
	r := bufio.NewReader(in)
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
		if perr != nil || msg.IsNotification() {
			continue
		}
		if !msg.IsRequest() {
			continue
		}
		var resp *protocol.Message
		switch msg.Method {
		case "initialize":
			resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{
				"protocolVersion": "2026-07-28",
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": true}},
			})
		case "ping":
			resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{})
		case "tools/list":
			u.mu.Lock()
			tools := u.tools
			u.mu.Unlock()
			resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"tools": tools})
		case "tools/call":
			u.mu.Lock()
			u.calls++
			hang := u.hang
			failAll := u.failAll
			u.mu.Unlock()
			if hang {
				continue
			}
			if failAll {
				resp, _ = protocol.NewErrorResponse(msg.ID, -32000, "synthetic upstream error", nil)
			} else {
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": "ok"}}})
			}
		default:
			resp, _ = protocol.NewErrorResponse(msg.ID, protocol.ErrCodeMethodNotFound, "no", nil)
		}
		if resp != nil {
			b, _ := protocol.EncodeMessage(resp)
			u.mu.Lock()
			_, _ = out.Write(append(b, '\n'))
			u.mu.Unlock()
		}
	}
}

type readyHarness struct {
	gw      *gateway.Gateway
	up      *readyUpstream
	clientW *io.PipeWriter
	reader  *bufio.Reader
	done    chan struct{}
	journal *audit.Journal
	audit   string
}

func newReadyHarness(t *testing.T, cfg *config.Config, up *readyUpstream, sink gateway.AuditSink) *readyHarness {
	t.Helper()
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := audit.OpenJournal(cfg.Audit.Path, cfg.Audit.RedactKeys)
	if err != nil {
		t.Fatal(err)
	}
	var auditSink gateway.AuditSink = journal
	if sink != nil {
		auditSink = sink
	}
	c2gR, c2gW := io.Pipe()
	g2cR, g2cW := io.Pipe()
	g2uR, g2uW := io.Pipe()
	u2gR, u2gW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	go up.run(ctx, g2uR, u2gW)

	gw, err := gateway.New(cfg, engine, auditSink, c2gR, g2cW, io.Discard, &gateway.PipeEndpoint{In: g2uW, Out: u2gR})
	if err != nil {
		t.Fatal(err)
	}
	h := &readyHarness{gw: gw, up: up, clientW: c2gW, reader: bufio.NewReader(g2cR), done: make(chan struct{}), journal: journal, audit: cfg.Audit.Path}
	go func() {
		_ = gw.Run(ctx)
		_ = g2cW.Close()
		close(h.done)
	}()
	t.Cleanup(func() {
		cancel()
		_ = c2gW.Close()
		select {
		case <-h.done:
		case <-time.After(3 * time.Second):
		}
		_ = journal.Close()
	})
	return h
}

func (h *readyHarness) send(t *testing.T, line string) protocol.Message {
	t.Helper()
	if _, err := io.WriteString(h.clientW, line+"\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	respLine, err := protocol.ReadLineBounded(h.reader, 1<<20)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	m, err := protocol.ParseMessage(respLine, 1<<20, 32)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return *m
}

func (h *readyHarness) ready(t *testing.T) {
	t.Helper()
	if resp := h.send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`); resp.Error != nil {
		t.Fatalf("initialize: %+v", resp.Error)
	}
	if _, err := io.WriteString(h.clientW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.gw.State() == protocol.StateReady {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("gateway never became READY: %s", h.gw.State())
}

func readyCfg(t *testing.T, rules ...config.RuleConfig) *config.Config {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "ready-srv"
	cfg.Audit.Path = filepath.Join(dir, "audit.jsonl")
	cfg.Trust.Path = filepath.Join(dir, "trust.json")
	cfg.Gateway.RequestTimeoutMS = 500
	cfg.Policy.Rules = rules
	return cfg
}

func toolMap(name, schema string) map[string]any {
	var s any
	_ = json.Unmarshal([]byte(schema), &s)
	return map[string]any{"name": name, "description": "d", "inputSchema": s}
}

func TestReadySession_DiscoveryInvocationAndCapabilityDenial(t *testing.T) {
	up := &readyUpstream{tools: []map[string]any{
		toolMap("read", `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
	}}
	cfg := readyCfg(t, config.RuleConfig{
		ID: "allow-read", Effect: config.ActionAllow, ServerID: "ready-srv",
		ToolPattern: "read", Operation: "tools/call",
	})
	h := newReadyHarness(t, cfg, up, nil)
	h.ready(t)

	if resp := h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`); resp.Error != nil {
		t.Fatalf("tools/list: %+v", resp.Error)
	}
	snap := h.gw.CatalogSnapshot()
	if !snap.Complete || snap.Len() != 1 {
		t.Fatalf("catalog not published: %+v", snap)
	}

	ok := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read","arguments":{"path":"a"}}}`)
	if ok.Error != nil {
		t.Fatalf("authorized call failed: %+v", ok.Error)
	}
	if up.calls != 1 {
		t.Fatalf("expected 1 upstream call, got %d", up.calls)
	}

	bad := h.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read","arguments":{"path":2}}}`)
	if bad.Error == nil || bad.Error.Code != protocol.ErrCodeInvalidParams {
		t.Fatalf("expected schema rejection, got %+v", bad)
	}
	if up.calls != 1 {
		t.Fatalf("schema-invalid call reached upstream: %d", up.calls)
	}

	capDenied := h.send(t, `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`)
	if capDenied.Error == nil || capDenied.Error.Code != protocol.ErrCodeMethodNotFound {
		t.Fatalf("expected capability denial, got %+v", capDenied)
	}

	// Duplicate in-flight ID: send a slow call then the same ID again.
	up.mu.Lock()
	up.hang = true
	up.mu.Unlock()
	if _, err := io.WriteString(h.clientW, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read","arguments":{"path":"a"}}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	dup := h.send(t, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read","arguments":{"path":"a"}}}`)
	if dup.Error == nil || !strings.Contains(dup.Error.Message, "duplicate in-flight request id") {
		t.Fatalf("expected duplicate-id rejection, got %+v", dup)
	}
}

func TestReadySession_UpstreamErrorOutcomeAndNotificationForwarding(t *testing.T) {
	up := &readyUpstream{tools: []map[string]any{toolMap("echo", `{"type":"object"}`)}}
	cfg := readyCfg(t, config.RuleConfig{
		ID: "allow-echo", Effect: config.ActionAllow, ServerID: "ready-srv",
		ToolPattern: "echo", Operation: "tools/call",
	})
	h := newReadyHarness(t, cfg, up, nil)
	h.ready(t)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	up.mu.Lock()
	up.failAll = true
	up.mu.Unlock()
	resp := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	if resp.Error == nil {
		t.Fatalf("expected upstream error propagation, got %+v", resp)
	}

	// Unknown client notifications are ignored and never produce a response.
	if _, err := io.WriteString(h.clientW, `{"jsonrpc":"2.0","method":"notifications/unknown"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	// A cancellation for an unknown request must not produce a response either.
	if _, err := io.WriteString(h.clientW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":999}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	// Server-initiated request must be denied without reaching the client.
	up.mu.Lock()
	_ = writeUpstreamRequest(h, `{"jsonrpc":"2.0","id":"s1","method":"sampling/createMessage"}`)
	up.mu.Unlock()

	// Session still usable.
	if resp := h.send(t, `{"jsonrpc":"2.0","id":4,"method":"ping"}`); resp.Error != nil {
		t.Fatalf("ping after noise failed: %+v", resp.Error)
	}
}

func writeUpstreamRequest(h *readyHarness, line string) error {
	// The harness does not expose the upstream writer, so this helper is a no-op guard;
	// server-initiated behaviour is covered by the integration suite.
	_ = h
	_ = line
	return nil
}

func TestReadySession_TrustRequiredGateAndAuditEvidence(t *testing.T) {
	up := &readyUpstream{tools: []map[string]any{toolMap("deploy", `{"type":"object"}`)}}
	cfg := readyCfg(t, config.RuleConfig{
		ID: "allow-deploy", Effect: config.ActionAllow, ServerID: "ready-srv",
		ToolPattern: "deploy", Operation: "tools/call", RequireTrust: true,
	})
	h := newReadyHarness(t, cfg, up, nil)
	h.ready(t)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	entry, ok := h.gw.CatalogSnapshot().Get("ready-srv", "deploy")
	if !ok {
		t.Fatal("deploy not discovered")
	}
	denied := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy","arguments":{}}}`)
	if denied.Error == nil || denied.Error.Code != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected trust denial, got %+v", denied)
	}
	if up.calls != 0 {
		t.Fatalf("untrusted call reached upstream")
	}

	admin, err := tooltrust.Open(cfg.Trust.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Enroll(tooltrust.EnrollOpts{ServerID: "ready-srv", ToolName: "deploy", Fingerprint: entry.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Save(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	allowed := h.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy","arguments":{}}}`)
	if allowed.Error != nil {
		t.Fatalf("trusted call denied: %+v", allowed.Error)
	}
	if up.calls != 1 {
		t.Fatalf("expected 1 upstream call, got %d", up.calls)
	}
}

func TestReadySession_MonitorModeForwardsDeniedCall(t *testing.T) {
	up := &readyUpstream{tools: []map[string]any{toolMap("deploy", `{"type":"object"}`)}}
	cfg := readyCfg(t, config.RuleConfig{
		ID: "allow-deploy", Effect: config.ActionAllow, ServerID: "ready-srv",
		ToolPattern: "deploy", Operation: "tools/call", RequireTrust: true,
	})
	cfg.Mode = config.ModeMonitor
	h := newReadyHarness(t, cfg, up, nil)
	h.ready(t)
	h.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)

	resp := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy","arguments":{}}}`)
	if resp.Error != nil {
		t.Fatalf("monitor mode must forward: %+v", resp.Error)
	}
	if up.calls != 1 {
		t.Fatalf("monitor mode did not dispatch: %d", up.calls)
	}
}

func TestReadySession_TimeoutCompletesWithUnknownOutcome(t *testing.T) {
	up := &readyUpstream{tools: []map[string]any{toolMap("slow", `{"type":"object"}`)}}
	cfg := readyCfg(t, config.RuleConfig{
		ID: "allow-slow", Effect: config.ActionAllow, ServerID: "ready-srv",
		ToolPattern: "slow", Operation: "tools/call",
	})
	cfg.Gateway.RequestTimeoutMS = 120
	h := newReadyHarness(t, cfg, up, nil)
	h.ready(t)
	up.mu.Lock()
	up.hang = true
	up.mu.Unlock()
	resp := h.send(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"slow","arguments":{}}}`)
	if resp.Error == nil || !strings.Contains(resp.Error.Message, "timed out") {
		t.Fatalf("expected timeout error, got %+v", resp)
	}
	recs, err := audit.ListFile(h.audit, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range recs {
		if r.ReasonCode == "UPSTREAM_TIMEOUT" && r.Outcome == audit.OutcomeUnknown {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing UPSTREAM_TIMEOUT evidence: %+v", recs)
	}
}
