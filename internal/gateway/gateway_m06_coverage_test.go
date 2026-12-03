package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"sync"
	"testing"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/gateway"
	"github.com/kernveil/kernveil/internal/policy"
)

func TestGateway_PaginationCancelAndSessionID(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeGateway
	cfg.Policy.DefaultAction = config.ActionDeny
	cfg.Policy.Rules = []config.RuleConfig{{
		ID:          "allow-t1",
		Effect:      config.ActionAllow,
		ServerID:    cfg.Gateway.ServerID,
		ToolPattern: "t1",
		Operation:   "tools/call",
	}}
	dir := t.TempDir()
	cfg.Trust.Path = filepath.Join(dir, "trust.json")
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	up := &fakeUpstream{}
	gw, err := gateway.New(cfg, eng, j, clientInR, clientOutW, io.Discard, up)
	if err != nil {
		t.Fatal(err)
	}
	gw.SetSessionID("kvs-custom-m06")
	if gw.SessionID() != "kvs-custom-m06" {
		t.Fatalf("unexpected SessionID %q", gw.SessionID())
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

	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`+"\n")
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, up.readReq()) + `,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"u","version":"1"}}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("init error: %v", m)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	// Multi-page tools/list: page 1 returns nextCursor="p2", triggers internal fetchToolsPage -> page 2 completes catalog.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	req2 := up.readReq()
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, req2) + `,"result":{"tools":[{"name":"t1","description":"first","inputSchema":{"type":"object"}}],"nextCursor":"p2"}}` + "\n")
	if m := nextOut(); m["error"] != nil {
		t.Fatalf("page1 tools/list failed: %v", m)
	}
	reqPage2 := up.readReq()
	up.push(`{"jsonrpc":"2.0","id":` + idOf(t, reqPage2) + `,"result":{"tools":[{"name":"t2","description":"second","inputSchema":{"type":"object"}}]}}` + "\n")

	// Wait briefly by issuing a call to t2 or ping, plus exercise notifications/cancelled on an in-flight call.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t1","arguments":{}}}`+"\n")
	_ = up.readReq()
	// Cancel request id 3 before upstream replies -> notification forwarded to upstream, id 3 dropped cleanly from pending!
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}`+"\n")
	for {
		line := up.read()
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["method"] == "notifications/cancelled" {
			break
		}
	}

	_ = clientInW.Close()
	cancel()
	wg.Wait()
}
