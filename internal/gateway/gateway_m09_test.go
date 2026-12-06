package gateway_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/gateway"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/protocol"
)

// TestMission09_D09_01_NullOrOmittedArgsCannotBypassRequiredSchema verifies that
// tools declaring required/closed object schemas without an explicit "type":"object"
// fail closed when arguments are omitted or null, while object schemas with no
// required keys normalize omitted arguments to {}.
func TestMission09_D09_01_NullOrOmittedArgsCannotBypassRequiredSchema(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Gateway.RequestTimeoutMS = 1000
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "allow-tools", Effect: config.ActionAllow, ServerID: "srv", ToolPattern: "*", Operation: "tools/call"},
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

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()
	defer clientInW.Close()
	defer upInW.Close()

	var reqCalls, optCalls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go func() {
		defer upOutW.Close()
		r := bufio.NewReader(upInR)
		for {
			line, err := protocol.ReadLineBounded(r, 65536)
			if err != nil {
				return
			}
			msg, err := protocol.ParseMessage(line, 65536, 32)
			if err != nil || !msg.IsRequest() {
				continue
			}
			var resp *protocol.Message
			switch msg.Method {
			case "initialize":
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
			case "tools/list":
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{
					"tools": []map[string]any{
						{
							"name":        "need_path_implicit_obj",
							"description": "requires path without explicit top-level type",
							"inputSchema": map[string]any{
								"properties": map[string]any{"path": map[string]any{"type": "string"}},
								"required":   []string{"path"},
							},
						},
						{
							"name":        "ping_optional",
							"description": "object schema with optional fields",
							"inputSchema": map[string]any{
								"type":       "object",
								"properties": map[string]any{"note": map[string]any{"type": "string"}},
							},
						},
					},
				})
			case "tools/call":
				var p struct {
					Name string `json:"name"`
				}
				_ = json.Unmarshal(msg.Params, &p)
				if p.Name == "need_path_implicit_obj" {
					reqCalls.Add(1)
				} else {
					optCalls.Add(1)
				}
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": "ok"}}})
			}
			if resp != nil {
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

	outR := bufio.NewReader(clientOutR)
	send := func(line string) *protocol.Message {
		t.Helper()
		if _, err := io.WriteString(clientInW, line+"\n"); err != nil {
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

	if m := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`); m.Error != nil {
		t.Fatalf("init error: %+v", m.Error)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`+"\n")
	if m := send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`); m.Error != nil {
		t.Fatalf("tools/list error: %+v", m.Error)
	}

	// Both omitted arguments and explicit null arguments MUST fail schema validation on required fields.
	rOmitted := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"need_path_implicit_obj"}}`)
	if rOmitted.Error == nil || rOmitted.Error.Code != protocol.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 for omitted args on implicit-object required schema, got %+v", rOmitted)
	}
	rNull := send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"need_path_implicit_obj","arguments":null}}`)
	if rNull.Error == nil || rNull.Error.Code != protocol.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 for null args on implicit-object required schema, got %+v", rNull)
	}
	if reqCalls.Load() != 0 {
		t.Fatalf("required-schema bypass reached upstream %d times", reqCalls.Load())
	}

	// Omitted arguments on optional object tool succeed without forcing synthetic arguments field failure,
	// whereas explicit null on strict "type":"object" remains rejected.
	rOptOmitted := send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ping_optional"}}`)
	if rOptOmitted.Error != nil {
		t.Fatalf("expected omitted args on optional object schema to succeed, got %+v", rOptOmitted.Error)
	}
	if optCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call for optional tool, got %d", optCalls.Load())
	}
	rOptNull := send(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ping_optional","arguments":null}}`)
	if rOptNull.Error == nil || rOptNull.Error.Code != protocol.ErrCodeInvalidParams {
		t.Fatalf("expected -32602 for explicit null against type:object, got %+v", rOptNull)
	}

	_ = clientInW.Close()
	wg.Wait()
}

// TestMission09_D09_02_InterruptedApprovedCallMarksOutcomeUnknownAndAuditsClaim
// verifies that if upstream drops mid-flight during an approved single-use call,
// failIncompleteRequests transitions the approval record from CLAIMED to OUTCOME_UNKNOWN
// and records approval/capability/digest IDs on INTERRUPTED_SESSION.
func TestMission09_D09_02_InterruptedApprovedCallMarksOutcomeUnknownAndAuditsClaim(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Gateway.RequestTimeoutMS = 5000
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "app-write", Effect: config.ActionRequireApproval, ServerID: "srv", ToolPattern: "write_file", Operation: "tools/call"},
	}
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	kr, err := keyring.Open(filepath.Join(dir, "keyring"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Init("local-operator", now); err != nil {
		t.Fatal(err)
	}
	sessStore, err := identity.OpenSessionStore(filepath.Join(dir, "sessions"))
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessStore.CreateSession(identity.SessionIdentity{
		Principal: "mcp-agent", Issuer: "local-operator", Mode: config.ModeGateway,
		Domain: identity.DomainMCP, PolicyDigest: eng.PolicyDigest(),
	}, 30*time.Minute, kr, now)
	if err != nil {
		t.Fatal(err)
	}
	appStore, err := approval.Open(filepath.Join(dir, "approvals"), 16)
	if err != nil {
		t.Fatal(err)
	}
	clock := now
	svc := authorization.NewService(kr, sessStore, appStore, j)
	svc.RequireSession = true
	svc.Now = func() time.Time { return clock }

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()
	defer clientInW.Close()
	defer upInW.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Mock upstream drops pipe as soon as tools/call arrives!
	go func() {
		defer upOutW.Close()
		r := bufio.NewReader(upInR)
		for {
			line, err := protocol.ReadLineBounded(r, 65536)
			if err != nil {
				return
			}
			msg, err := protocol.ParseMessage(line, 65536, 32)
			if err != nil || !msg.IsRequest() {
				continue
			}
			var resp *protocol.Message
			switch msg.Method {
			case "initialize":
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
			case "tools/list":
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{
					"tools": []map[string]any{{"name": "write_file", "inputSchema": map[string]any{"type": "object"}}},
				})
			case "tools/call":
				_ = upInR.Close()
				return // drop upstream abruptly mid-flight
			}
			if resp != nil {
				b, _ := protocol.EncodeMessage(resp)
				_, _ = upOutW.Write(append(b, '\n'))
			}
		}
	}()

	gw, err := gateway.New(cfg, eng, j, clientInR, clientOutW, io.Discard, &gateway.PipeEndpoint{In: upInW, Out: upOutR})
	if err != nil {
		t.Fatal(err)
	}
	gw.SetSessionID(sess.SessionID)
	gw.SetAuthorization(svc, "mcp-agent")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer clientOutW.Close()
		_ = gw.Run(ctx)
	}()

	outR := bufio.NewReader(clientOutR)
	send := func(line string) *protocol.Message {
		t.Helper()
		if _, err := io.WriteString(clientInW, line+"\n"); err != nil {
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

	if m := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`); m.Error != nil {
		t.Fatal(m.Error)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`+"\n")
	if m := send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`); m.Error != nil {
		t.Fatal(m.Error)
	}

	r1 := send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out.txt"}}}`)
	var data map[string]string
	_ = json.Unmarshal(r1.Error.Data, &data)
	appID := data["approval_id"]
	if appID == "" {
		t.Fatalf("expected approval_id in %+v", r1.Error)
	}

	clock = now.Add(time.Second)
	approved, _, err := appStore.Approve(appID, "local-operator", "", "reviewer", "kernveil-mcp", "ok", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}
	clock = now.Add(2 * time.Second)
	_, _ = io.WriteString(clientInW, fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out.txt"},"_meta":{"kernveil":{"approval_id":%q}}}}`+"\n", appID))

	wg.Wait()

	rec, err := appStore.Get(appID, clock)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != approval.StatusOutcomeUnknown {
		t.Fatalf("expected interrupted claim status %q, got %q", approval.StatusOutcomeUnknown, rec.Status)
	}

	allRecs, err := audit.ListFile(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	var recs []audit.Record
	for _, r := range allRecs {
		if r.ReasonCode == "INTERRUPTED_SESSION" {
			recs = append(recs, r)
		}
	}
	if len(recs) != 1 || recs[0].ApprovalID != appID || recs[0].CapabilityID != approved.CapabilityID || recs[0].ActionDigest == "" {
		t.Fatalf("expected INTERRUPTED_SESSION audit record with full approval/capability/digest metadata, got %+v", recs)
	}
}

// TestMission09_D09_03_PaginatedRefreshCatalogCancelsCleanlyOnShutdown ensures
// Shutdown/context cancellation stops paginated catalog refresh without leaking a goroutine
// or racing audit journal closure after Run returns.
func TestMission09_D09_03_PaginatedRefreshCatalogCancelsCleanlyOnShutdown(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Gateway.RequestTimeoutMS = 5000 // long enough to catch leaks if not canceled immediately
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	j, err := audit.OpenJournal(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	upInR, upInW := io.Pipe()
	upOutR, upOutW := io.Pipe()
	defer clientInW.Close()
	defer upInW.Close()

	baseGoroutines := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	page2Seen := make(chan struct{})
	var page2Once sync.Once

	go func() {
		defer upOutW.Close()
		r := bufio.NewReader(upInR)
		for {
			line, err := protocol.ReadLineBounded(r, 65536)
			if err != nil {
				return
			}
			msg, err := protocol.ParseMessage(line, 65536, 32)
			if err != nil || !msg.IsRequest() {
				continue
			}
			switch msg.Method {
			case "initialize":
				resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
				b, _ := protocol.EncodeMessage(resp)
				_, _ = upOutW.Write(append(b, '\n'))
			case "tools/list":
				// Return page 1 with nextCursor, then observe page 2 arrival and hold until shutdown.
				if !strings.Contains(string(msg.Params), "page-2") {
					resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{
						"tools":      []map[string]any{{"name": "t1", "inputSchema": map[string]any{"type": "object"}}},
						"nextCursor": "page-2",
					})
					b, _ := protocol.EncodeMessage(resp)
					_, _ = upOutW.Write(append(b, '\n'))
				} else {
					page2Once.Do(func() { close(page2Seen) })
				}
			}
		}
	}()

	gw, err := gateway.New(cfg, eng, j, clientInR, clientOutW, io.Discard, &gateway.PipeEndpoint{In: upInW, Out: upOutR})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer clientOutW.Close()
		done <- gw.Run(ctx)
	}()

	outR := bufio.NewReader(clientOutR)
	send := func(line string) *protocol.Message {
		_, _ = io.WriteString(clientInW, line+"\n")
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

	if m := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`); m.Error != nil {
		t.Fatal(m.Error)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`+"\n")
	if m := send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`); m.Error != nil {
		t.Fatal(m.Error)
	}

	select {
	case <-page2Seen:
	case <-time.After(2 * time.Second):
		t.Fatal("paginated page-2 tools/list request did not arrive")
	}

	cancel()
	_ = clientInW.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Gateway.Run did not shut down promptly on cancellation")
	}

	// Give any unawaited background writer a chance to surface if bgWG/ctx wiring were broken.
	time.Sleep(25 * time.Millisecond)
	if err := j.Close(); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatalf("unexpected journal close error: %v", err)
	}
	res, vErr := audit.VerifyFile(auditPath)
	if vErr != nil || !res.Valid {
		t.Fatalf("audit journal integrity check failed after shutdown: valid=%v err=%v", res.Valid, vErr)
	}
	allRecs, lErr := audit.ListFile(auditPath, 0)
	if lErr != nil {
		t.Fatalf("list audit journal: %v", lErr)
	}
	for _, rec := range allRecs {
		if rec.ReasonCode == "CATALOG_PAGINATION_FAILED" {
			t.Fatalf("shutdown cancellation leaked context.Background() pagination failure audit record")
		}
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("suspected goroutine leak after Run returned: base=%d now=%d", baseGoroutines, runtime.NumGoroutine())
}
