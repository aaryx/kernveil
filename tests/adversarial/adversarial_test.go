package adversarial_test

import (
	"bufio"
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
)

func TestAdversarial_CancellationRaceAndUpstreamDisconnect(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "adv-audit.jsonl")
	cfg := config.DefaultConfig()
	cfg.Audit.Path = auditPath
	cfg.Gateway.ServerID = "adv-srv"
	cfg.Gateway.MaxInFlightRequests = 2
	cfg.Gateway.RequestTimeoutMS = 500
	cfg.Policy.Rules = []config.RuleConfig{
		{
			ID:          "allow-slow",
			Effect:      config.ActionAllow,
			ServerID:    "adv-srv",
			ToolPattern: "slow_tool",
			Operation:   "tools/call",
		},
	}

	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := audit.OpenJournal(auditPath, cfg.Audit.RedactKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	c2gR, c2gW := io.Pipe()
	g2cR, g2cW := io.Pipe()
	g2uR, g2uW := io.Pipe()
	u2gR, u2gW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Upstream responds to initialize, then reads slow_tool and hangs until u2gW closes (simulating crash).
	var upWG sync.WaitGroup
	upWG.Add(1)
	go func() {
		defer upWG.Done()
		r := bufio.NewReader(g2uR)
		for {
			line, err := protocol.ReadLineBounded(r, 1<<20)
			if err != nil {
				return
			}
			m, err := protocol.ParseMessage(line, 1<<20, 32)
			if err != nil {
				continue
			}
			if m.IsRequest() && m.Method == "initialize" {
				resp, _ := protocol.NewResultResponse(m.ID, map[string]any{
					"protocolVersion": "2026-07-28",
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "hang", "version": "1"},
				})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = u2gW.Write(append(b, '\n'))
			}
			if m.IsRequest() && m.Method == "tools/call" {
				// Simulate upstream crash mid-flight on second call by closing stdout.
				var p struct {
					Arguments map[string]any `json:"arguments"`
				}
				_ = json.Unmarshal(m.Params, &p)
				if p.Arguments["crash"] == true {
					_ = u2gW.Close()
					return
				}
			}
		}
	}()

	gw, err := gateway.New(cfg, eng, journal, c2gR, g2cW, io.Discard, &gateway.PipeEndpoint{In: g2uW, Out: u2gR})
	if err != nil {
		t.Fatal(err)
	}
	gwDone := make(chan error, 1)
	go func() {
		gwDone <- gw.Run(ctx)
		_ = g2cW.Close()
	}()

	cr := bufio.NewReader(g2cR)
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{}}}`+"\n")
	if _, err := protocol.ReadLineBounded(cr, 1<<20); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	// Send call and immediately cancel it via notification; must not emit a notification response.
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}`+"\n")
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`+"\n")
	// Send unknown cancellation; must not panic or respond.
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9999}}`+"\n")

	// Trigger upstream disconnect mid-flight.
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"slow_tool","arguments":{"crash":true}}}`+"\n")

	select {
	case <-gwDone:
	case <-time.After(3 * time.Second):
		t.Fatal("gateway did not shut down cleanly after upstream disconnect")
	}
	_ = c2gW.Close()
	upWG.Wait()
	_ = journal.Close()

	recs, err := audit.ListFile(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundUnknown := false
	for _, r := range recs {
		if r.Outcome == audit.OutcomeUnknown {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatalf("expected OutcomeUnknown audit record for interrupted call, got: %+v", recs)
	}

	vr, err := audit.VerifyFile(auditPath)
	if err != nil || !vr.Valid {
		t.Fatalf("audit chain invalid after crash recovery: vr=%+v err=%v", vr, err)
	}
}

func TestAdversarial_DuplicateRequestIDsRejected(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "dup-audit.jsonl")
	cfg := config.DefaultConfig()
	cfg.Audit.Path = auditPath
	cfg.Gateway.ServerID = "dup-srv"
	cfg.Gateway.RequestTimeoutMS = 1000
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "allow-slow", Effect: config.ActionAllow, ServerID: "dup-srv", ToolPattern: "slow", Operation: "tools/call"},
	}

	eng, _ := policy.NewEngine(cfg)
	journal, _ := audit.OpenJournal(auditPath, nil)
	defer journal.Close()

	c2gR, c2gW := io.Pipe()
	g2cR, g2cW := io.Pipe()
	g2uR, g2uW := io.Pipe()
	u2gR, u2gW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		r := bufio.NewReader(g2uR)
		for {
			line, err := protocol.ReadLineBounded(r, 1<<20)
			if err != nil {
				return
			}
			m, err := protocol.ParseMessage(line, 1<<20, 32)
			if err != nil {
				continue
			}
			if m.IsRequest() && m.Method == "initialize" {
				resp, _ := protocol.NewResultResponse(m.ID, map[string]any{"protocolVersion": "2026-07-28", "capabilities": map[string]any{}})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = u2gW.Write(append(b, '\n'))
			}
		}
	}()

	gw, _ := gateway.New(cfg, eng, journal, c2gR, g2cW, io.Discard, &gateway.PipeEndpoint{In: g2uW, Out: u2gR})
	go func() {
		_ = gw.Run(ctx)
		_ = g2cW.Close()
	}()

	cr := bufio.NewReader(g2cR)
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{}}}`+"\n")
	_, _ = protocol.ReadLineBounded(cr, 1<<20)
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"slow"}}`+"\n")
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"slow"}}`+"\n")

	line, err := protocol.ReadLineBounded(cr, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(line), "duplicate in-flight request id") {
		t.Fatalf("expected duplicate request id rejection, got %s", string(line))
	}
	_ = c2gW.Close()
	cancel()
}
