package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/gateway"
	"github.com/kernveil/kernveil/internal/policy"
)

func TestGateway_ToolsListChangedInvalidatesCatalogFailClosed(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeGateway
	cfg.Policy.DefaultAction = config.ActionDeny
	cfg.Policy.Rules = []config.RuleConfig{{
		ID:          "allow-echo",
		Effect:      config.ActionAllow,
		ServerID:    cfg.Gateway.ServerID,
		ToolPattern: "echo",
		Operation:   "tools/call",
	}}

	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	j, err := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	cfg.Trust.Path = filepath.Join(dir, "trust.json")
	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()

	up := &fakeUpstream{}
	gw, err := gateway.New(cfg, eng, j, clientInR, clientOutW, io.Discard, up)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = gw.Run(ctx)
		_ = clientOutW.Close()
	}()

	nextOut := newLineReader(t, clientOutR)

	// 1. Initialize & ready.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`+"\n")
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, up.read()) + `,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true}},"serverInfo":{"name":"up","version":"1"}}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("init error: %v", m)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	// 2. Discover tools/list -> echo is now in authoritative catalog.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	req2 := up.readReq()
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, req2) + `,"result":{"tools":[{"name":"echo","description":"safe echo","inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"additionalProperties":false}}]}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("tools/list error: %v", m)
	}

	// 3. Tool call succeeds while catalog is fresh.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`+"\n")
	req3 := up.readReq()
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, req3) + `,"result":{"content":[{"type":"text","text":"hi"}]}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("expected allow before list_changed, got %v", m)
	}

	// 4. Upstream emits notifications/tools/list_changed -> catalog must be marked STALE.
	up.push(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` + "\n")
	notif := nextOut()
	if notif["method"] != "notifications/tools/list_changed" {
		t.Fatalf("expected notification forward, got %v", notif)
	}

	// 5. Subsequent tools/call BEFORE refreshing tools/list MUST fail closed in GATEWAY mode!
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"stale"}}}`+"\n")
	staleResp := nextOut()
	if staleResp["error"] == nil {
		t.Fatalf("expected fail-closed error on stale catalog after tools/list_changed, got %v", staleResp)
	}
	// 6. Explicit tools/list refresh clears staleness and restores calls.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`+"\n")
	req5 := up.readReq()
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, req5) + `,"result":{"tools":[{"name":"echo","description":"safe echo","inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"additionalProperties":false}}]}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("refresh tools/list failed: %v", m)
	}

	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":{"text":"fresh"}}}`+"\n")
	req6 := up.readReq()
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, req6) + `,"result":{"content":[{"type":"text","text":"fresh"}]}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("expected allow after fresh tools/list, got %v", m)
	}

	_ = clientInW.Close()
	cancel()
	wg.Wait()

	recs, err := audit.ListFile(filepath.Join(dir, "audit.jsonl"), 0)
	if err != nil {
		t.Fatal(err)
	}
	sawStale := false
	for _, r := range recs {
		if r.ReasonCode == "CATALOG_STALE" {
			sawStale = true
		}
	}
	if !sawStale {
		t.Fatalf("expected CATALOG_STALE audit record after list_changed; got %+v", recs)
	}
}

func idOf(t *testing.T, line string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &m); err != nil {
		t.Fatalf("decode upstream req %q: %v", line, err)
	}
	b, _ := json.Marshal(m["id"])
	return string(b)
}

func newLineReader(t *testing.T, r io.Reader) func() map[string]any {
	t.Helper()
	dec := json.NewDecoder(r)
	return func() map[string]any {
		t.Helper()
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("read client frame: %v", err)
		}
		return m
	}
}

type fakeUpstream struct {
	mu     sync.Mutex
	inR    *io.PipeReader
	inW    *io.PipeWriter
	outR   *io.PipeReader
	outW   *io.PipeWriter
	inited bool
	dec    *json.Decoder
}

func (f *fakeUpstream) ensure() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.inited {
		f.inR, f.inW = io.Pipe()
		f.outR, f.outW = io.Pipe()
		f.dec = json.NewDecoder(f.inR)
		f.inited = true
	}
}

func (f *fakeUpstream) Write(p []byte) (int, error) {
	f.ensure()
	return f.inW.Write(p)
}

func (f *fakeUpstream) Read(p []byte) (int, error) {
	f.ensure()
	return f.outR.Read(p)
}

func (f *fakeUpstream) Reader() io.Reader { f.ensure(); return f.outR }
func (f *fakeUpstream) Writer() io.Writer { f.ensure(); return f.inW }

func (f *fakeUpstream) Close() error {
	f.ensure()
	_ = f.inW.Close()
	_ = f.outW.Close()
	return nil
}

func (f *fakeUpstream) read() string {
	f.ensure()
	var raw json.RawMessage
	if err := f.dec.Decode(&raw); err != nil {
		return "{}"
	}
	return string(raw)
}

func (f *fakeUpstream) readReq() string {
	for {
		line := f.read()
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["id"] != nil {
			return line
		}
	}
}

func (f *fakeUpstream) push(s string) {
	f.ensure()
	_, _ = io.WriteString(f.outW, s)
}
