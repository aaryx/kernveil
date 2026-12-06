package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/gateway"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/protocol"
)

func TestMission09_MCPProtocolConformanceMatrix(t *testing.T) {
	t.Run("supported_versions_and_legacy_opt_in", func(t *testing.T) {
		for _, ver := range []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"} {
			if !protocol.IsAllowedProtocolVersion(ver, config.DefaultConfig().Gateway.AllowedProtocolVersions) {
				t.Fatalf("default allowed versions missing %s", ver)
			}
		}
		if protocol.IsAllowedProtocolVersion("2024-11-05", config.DefaultConfig().Gateway.AllowedProtocolVersions) {
			t.Fatal("legacy 2024-11-05 should not be enabled without explicit config opt-in")
		}
	})

	t.Run("full_stdio_wire_conformance_matrix", func(t *testing.T) {
		dir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Gateway.ServerID = "srv"
		cfg.Gateway.RequestTimeoutMS = 1000
		cfg.Catalog.MaxPages = 2
		cfg.Policy.Rules = []config.RuleConfig{
			{ID: "allow-echo", Effect: config.ActionAllow, ServerID: "srv", ToolPattern: "echo", Operation: "tools/call"},
		}
		eng, err := policy.NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		j, err := audit.OpenJournal(filepath.Join(dir, "audit.jsonl"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer j.Close()

		cInR, cInW := io.Pipe()
		cOutR, cOutW := io.Pipe()
		uInR, uInW := io.Pipe()
		uOutR, uOutW := io.Pipe()
		defer cInW.Close()
		defer uInW.Close()

		cancelledCh := make(chan string, 2)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		go func() {
			defer uOutW.Close()
			r := bufio.NewReader(uInR)
			for {
				line, err := protocol.ReadLineBounded(r, 65536)
				if err != nil {
					return
				}
				msg, err := protocol.ParseMessage(line, 65536, 32)
				if err != nil {
					continue
				}
				if msg.IsNotification() {
					if msg.Method == "notifications/cancelled" {
						cancelledCh <- string(msg.Params)
					}
					continue
				}
				if !msg.IsRequest() {
					continue
				}
				var resp *protocol.Message
				switch msg.Method {
				case "initialize":
					resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
				case "ping":
					resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{})
				case "tools/list":
					resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{
						"tools": []map[string]any{
							{"name": "echo", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"msg": map[string]any{"type": "string"}}}},
						},
					})
				case "tools/call":
					if strings.Contains(string(msg.Params), "slow-cancel") {
						// Delay response long enough for client cancellation to fire, then also inject
						// a server-initiated request which gateway MUST deny fail-closed.
						srvReq := &protocol.Message{
							JSONRPC: protocol.JSONRPCVersion,
							ID:      json.RawMessage(`9001`),
							Method:  "sampling/createMessage",
							Params:  json.RawMessage(`{}`),
						}
						bReq, _ := protocol.EncodeMessage(srvReq)
						_, _ = uOutW.Write(append(bReq, '\n'))
						// Wait for denial error on uInR from next loop iteration, without replying to slow-cancel.
						continue
					}
					resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": "pong"}}})
				}
				if resp != nil {
					b, _ := protocol.EncodeMessage(resp)
					_, _ = uOutW.Write(append(b, '\n'))
				}
			}
		}()

		gw, err := gateway.New(cfg, eng, j, cInR, cOutW, io.Discard, &gateway.PipeEndpoint{In: uInW, Out: uOutR})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer cOutW.Close()
			_ = gw.Run(ctx)
		}()

		outR := bufio.NewReader(cOutR)
		send := func(line string) *protocol.Message {
			t.Helper()
			if _, err := io.WriteString(cInW, line+"\n"); err != nil {
				t.Fatal(err)
			}
			raw, err := protocol.ReadLineBounded(outR, 65536)
			if err != nil {
				t.Fatal(err)
			}
			m, err := protocol.ParseMessage(raw, 65536, 32)
			if err != nil {
				t.Fatal(err)
			}
			return m
		}

		// 1. Legacy 2024-11-05 rejected by default -> invalid params (-32602).
		if m := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`); m.Error == nil || m.Error.Code != protocol.ErrCodeInvalidParams {
			t.Fatalf("expected legacy protocol rejection (-32602), got %+v", m)
		}

		// 2. Numeric & string IDs distinguished + full handshake.
		if m := send(`{"jsonrpc":"2.0","id":99999999999999991,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`); m.Error != nil || string(m.ID) != "99999999999999991" {
			t.Fatalf("expected exact large integer ID preserved on initialize, got id=%s err=%+v", string(m.ID), m.Error)
		}
		_, _ = io.WriteString(cInW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

		// 3. String "10" vs numeric 10 IDs remain distinct + ping works.
		if m := send(`{"jsonrpc":"2.0","id":"10","method":"ping"}`); m.Error != nil || string(m.ID) != `"10"` {
			t.Fatalf("expected string ID \"10\" preserved, got %s err=%+v", string(m.ID), m.Error)
		}
		if m := send(`{"jsonrpc":"2.0","id":10,"method":"ping"}`); m.Error != nil || string(m.ID) != `10` {
			t.Fatalf("expected numeric ID 10 preserved, got %s err=%+v", string(m.ID), m.Error)
		}

		// 4. Discovery & unknown/unmediated capabilities denied (-32601).
		if m := send(`{"jsonrpc":"2.0","id":11,"method":"tools/list"}`); m.Error != nil {
			t.Fatalf("tools/list failed: %+v", m.Error)
		}
		for i, method := range []string{"resources/list", "resources/read", "prompts/list", "completion/complete"} {
			m := send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q}`, 20+i, method))
			if m.Error == nil || m.Error.Code != protocol.ErrCodeMethodNotFound {
				t.Fatalf("expected -32601 for unmediated method %s, got %+v", method, m)
			}
		}

		// 5. Malformed frames: batch array, duplicate keys, invalid UTF-8, trailing garbage -> -32700 ParseError with id:null.
		for _, bad := range [][]byte{
			[]byte(`[{"jsonrpc":"2.0","id":30,"method":"ping"}]`),
			[]byte(`{"jsonrpc":"2.0","id":31,"method":"ping","method":"tools/list"}`),
			[]byte("{\"jsonrpc\":\"2.0\",\"id\":32,\"method\":\"ping\xfe\"}"),
			[]byte(`{"jsonrpc":"2.0","id":33,"method":"ping"} trailing`),
		} {
			_, _ = cInW.Write(append(bad, '\n'))
			raw, err := protocol.ReadLineBounded(outR, 65536)
			if err != nil {
				t.Fatalf("reading parse error response: %v", err)
			}
			m, err := protocol.ParseMessage(raw, 65536, 32)
			if err != nil || m.Error == nil || m.Error.Code != protocol.ErrCodeParseError || string(bytes.TrimSpace(m.ID)) != "null" {
				t.Fatalf("expected -32700 parse error with id:null for %q, got %+v err=%v", string(bad), m, err)
			}
		}

		// 6. Unexpected client notification MUST NOT emit any response; confirm subsequent request returns next frame cleanly.
		_, _ = io.WriteString(cInW, `{"jsonrpc":"2.0","method":"notifications/unexpected_noop","params":{"x":1}}`+"\n")
		if m := send(`{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"ok"}}}`); m.Error != nil {
			t.Fatalf("unexpected error after notification noop: %+v", m.Error)
		}

		// 7. In-flight cancellation forwards notifications/cancelled + late cancellation is safe + server-initiated request denied & audited.
		_, _ = io.WriteString(cInW, `{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"slow-cancel"}}}`+"\n")
		time.Sleep(40 * time.Millisecond)
		_, _ = io.WriteString(cInW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":41}}`+"\n")
		select {
		case p := <-cancelledCh:
			if !strings.Contains(p, "client_cancelled") {
				t.Fatalf("expected forwarded cancellation reason, got %s", p)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive forwarded notifications/cancelled")
		}
		// Duplicate/late cancellation for already-cancelled request must never crash or reply.
		_, _ = io.WriteString(cInW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":41}}`+"\n")

		// Clean shutdown.
		_ = cInW.Close()
		wg.Wait()

		recs, err := audit.ListFile(filepath.Join(dir, "audit.jsonl"), 0)
		if err != nil {
			t.Fatal(err)
		}
		var sawServerReqDenied bool
		for _, r := range recs {
			if r.ReasonCode == "SERVER_INITIATED_REQUEST_DENIED" {
				sawServerReqDenied = true
			}
		}
		if !sawServerReqDenied {
			t.Fatal("expected SERVER_INITIATED_REQUEST_DENIED audited when upstream sent sampling/createMessage")
		}
	})
}
