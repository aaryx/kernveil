package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
)

func TestGateway_NewValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	cr, cw := io.Pipe()
	defer cr.Close()
	defer cw.Close()
	ep := &gateway.PipeEndpoint{In: cw, Out: cr}

	if _, err := gateway.New(nil, eng, j, strings.NewReader(""), io.Discard, io.Discard, ep); err == nil {
		t.Fatal("expected error for nil config")
	}
	if _, err := gateway.New(cfg, nil, j, strings.NewReader(""), io.Discard, io.Discard, ep); err == nil {
		t.Fatal("expected error for nil engine")
	}
	if _, err := gateway.New(cfg, eng, nil, strings.NewReader(""), io.Discard, io.Discard, ep); err == nil {
		t.Fatal("expected error for nil audit")
	}
	if _, err := gateway.New(cfg, eng, j, nil, io.Discard, io.Discard, ep); err == nil {
		t.Fatal("expected error for nil client IO")
	}
}

func TestGateway_MonitorModePingAndNotifications(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeMonitor
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		defer upOutW.Close()
		r := bufio.NewReader(upInR)
		for {
			line, err := protocol.ReadLineBounded(r, 4096)
			if err != nil {
				return
			}
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			msg, err := protocol.ParseMessage(line, 4096, 32)
			if err != nil || !msg.IsRequest() {
				continue
			}
			switch msg.Method {
			case "initialize":
				resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = upOutW.Write(append(b, '\n'))
			case "ping":
				resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{"pong": true})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = upOutW.Write(append(b, '\n'))
				// Also emit server notification tools/list_changed
				notif := `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` + "\n"
				_, _ = upOutW.Write([]byte(notif))
			case "tools/call":
				resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{
					"content": []map[string]any{{"type": "text", "text": "executed"}},
				})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = upOutW.Write(append(b, '\n'))
			}
		}
	}()

	var diag bytes.Buffer
	gw, err := gateway.New(cfg, eng, j, clientInR, clientOutW, &diag, &gateway.PipeEndpoint{In: upInW, Out: upOutR})
	if err != nil {
		t.Fatal(err)
	}

	var gwErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer clientOutW.Close()
		gwErr = gw.Run(ctx)
	}()

	replies := make(chan map[string]any, 16)
	go func() {
		defer close(replies)
		sc := bufio.NewScanner(clientOutR)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err == nil {
				replies <- m
			}
		}
	}()

	nextReply := func(step string) map[string]any {
		select {
		case m, ok := <-replies:
			if !ok {
				t.Fatalf("stdout closed during %s", step)
			}
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for reply at %s", step)
			return nil
		}
	}

	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`+"\n")
	initResp := nextReply("initialize")
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %v", initResp)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":2,"method":"ping"}`+"\n")
	// ping reply + notifications/tools/list_changed may arrive in either order after pong
	gotPong := false
	gotListChanged := false
	for i := 0; i < 2; i++ {
		m := nextReply("ping+notif")
		if m["method"] == "notifications/tools/list_changed" {
			gotListChanged = true
		} else if m["error"] == nil {
			gotPong = true
		}
	}
	if !gotPong || !gotListChanged {
		t.Fatalf("expected pong (%v) and tools/list_changed (%v)", gotPong, gotListChanged)
	}

	// In MONITOR mode, an unlisted tool is forwarded while logged as MONITOR_WOULD_DENY.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"unlisted_tool","arguments":{}}}`+"\n")
	monResp := nextReply("monitor tools/call")
	if monResp["error"] != nil {
		t.Fatalf("expected monitor mode to dispatch unlisted_tool, got %v", monResp)
	}

	_ = clientInW.Close()
	wg.Wait()
	if gwErr != nil {
		t.Fatalf("gateway returned error: %v", gwErr)
	}

	recs, err := audit.ListFile(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundMonitor := false
	foundNotif := false
	for _, r := range recs {
		if r.Outcome == audit.OutcomeMonitorWouldDeny && r.TargetIdentity == "default-mcp/unlisted_tool" {
			foundMonitor = true
		}
		if r.ReasonCode == "TOOLS_LIST_CHANGED_OBSERVED" {
			foundNotif = true
		}
	}
	if !foundMonitor || !foundNotif {
		t.Fatalf("expected MONITOR_WOULD_DENY (%v) and TOOLS_LIST_CHANGED_OBSERVED (%v), got %+v", foundMonitor, foundNotif, recs)
	}
}

func TestGateway_OversizedFrameTerminatesSessionFailClosed(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Gateway.MaxMessageBytes = 1024
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()
	defer upInR.Close()
	defer upOutW.Close()

	oversize := `{"jsonrpc":"2.0","id":1,"method":"ping","pad":"` + strings.Repeat("x", 1200) + `"}` + "\n"
	gw, err := gateway.New(cfg, eng, j, strings.NewReader(oversize), io.Discard, io.Discard, &gateway.PipeEndpoint{In: upInW, Out: upOutR})
	if err != nil {
		t.Fatal(err)
	}

	err = gw.Run(context.Background())
	if !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestGateway_TimeoutAndMaxInFlight(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Gateway.RequestTimeoutMS = 120
	cfg.Gateway.MaxInFlightRequests = 1
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "allow-slow", Effect: config.ActionAllow, ServerID: "default-mcp", ToolPattern: "slow_tool", Operation: "tools/call"},
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go func() {
		defer upOutW.Close()
		r := bufio.NewReader(upInR)
		for {
			line, err := protocol.ReadLineBounded(r, 4096)
			if err != nil {
				return
			}
			msg, err := protocol.ParseMessage(line, 4096, 32)
			if err != nil || !msg.IsRequest() {
				continue
			}
			if msg.Method == "initialize" {
				resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = upOutW.Write(append(b, '\n'))
			}
		}
	}()

	gw, err := gateway.New(cfg, eng, j, clientInR, clientOutW, io.Discard, &gateway.PipeEndpoint{In: upInW, Out: upOutR})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer clientOutW.Close()
		_ = gw.Run(ctx)
	}()

	replies := make(chan map[string]any, 16)
	go func() {
		defer close(replies)
		sc := bufio.NewScanner(clientOutR)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err == nil {
				replies <- m
			}
		}
	}()

	nextReply := func(step string) map[string]any {
		select {
		case m, ok := <-replies:
			if !ok {
				t.Fatalf("stdout closed waiting at %s", step)
			}
			return m
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for reply at %s", step)
			return nil
		}
	}

	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`+"\n")
	_ = nextReply("init")
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	// Send two requests immediately; the background stdout reader prevents io.Pipe deadlock.
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}`+"\n")
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}`+"\n")

	r1 := nextReply("r1")
	r2 := nextReply("r2")
	msgs := r1["error"].(map[string]any)["message"].(string) + " | " + r2["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msgs, "max_in_flight_requests limit reached") || !strings.Contains(msgs, "upstream request timed out") {
		t.Fatalf("expected saturation and timeout errors, got: %s", msgs)
	}

	_ = clientInW.Close()
	wg.Wait()

	recs, err := audit.ListFile(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundTimeout := false
	for _, r := range recs {
		if r.ReasonCode == "UPSTREAM_TIMEOUT" && r.Outcome == audit.OutcomeUnknown {
			foundTimeout = true
		}
	}
	if !foundTimeout {
		t.Fatalf("expected UPSTREAM_TIMEOUT record, got %+v", recs)
	}
}
