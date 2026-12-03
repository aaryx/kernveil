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
	"sync/atomic"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/approval"
	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/authorization"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/gateway"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
	"github.com/kernveil/kernveil/internal/policy"
	"github.com/kernveil/kernveil/internal/protocol"
)

func TestGateway_ApprovalLifecycleReplayTamperRevokeAndDeny(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Gateway.RequestTimeoutMS = 1000
	cfg.Policy.Rules = []config.RuleConfig{
		{
			ID:          "app-write",
			Effect:      config.ActionRequireApproval,
			ServerID:    "srv",
			ToolPattern: "write_file",
			Operation:   "tools/call",
		},
		{
			ID:          "deny-secret-path",
			Effect:      config.ActionDeny,
			ServerID:    "srv",
			ToolPattern: "write_file",
			Operation:   "tools/call",
			ArgConstraints: &config.ArgConstraints{
				Contains: map[string][]string{"path": {".env"}},
			},
		},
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
		Principal:    "mcp-agent",
		Issuer:       "local-operator",
		Mode:         config.ModeGateway,
		Domain:       identity.DomainMCP,
		PolicyDigest: eng.PolicyDigest(),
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

	var upstreamCalls atomic.Int32
	var sawKernveilMeta atomic.Bool

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Mock upstream MCP server.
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
					"tools": []map[string]any{{
						"name":        "write_file",
						"description": "write workspace file",
						"inputSchema": map[string]any{"type": "object"},
					}},
				})
			case "tools/call":
				upstreamCalls.Add(1)
				if bytes.Contains(msg.Params, []byte("kernveil")) || bytes.Contains(msg.Params, []byte("kva-")) {
					sawKernveilMeta.Store(true)
				}
				resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{
					"content": []map[string]any{{"type": "text", "text": "written"}},
				})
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

	var gwWG sync.WaitGroup
	gwWG.Add(1)
	go func() {
		defer gwWG.Done()
		defer clientOutW.Close()
		_ = gw.Run(ctx)
	}()

	outReader := bufio.NewReader(clientOutR)
	sendAndRecv := func(payload string) *protocol.Message {
		t.Helper()
		_, werr := io.WriteString(clientInW, payload+"\n")
		if werr != nil {
			t.Fatal(werr)
		}
		line, rerr := protocol.ReadLineBounded(outReader, 65536)
		if rerr != nil {
			t.Fatal(rerr)
		}
		msg, perr := protocol.ParseMessage(line, 65536, 32)
		if perr != nil {
			t.Fatal(perr)
		}
		return msg
	}

	// Initialize + tools/list catalog bootstrap.
	if m := sendAndRecv(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`); m.Error != nil {
		t.Fatalf("init error: %+v", m.Error)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`+"\n")
	if m := sendAndRecv(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`); m.Error != nil {
		t.Fatalf("tools/list error: %+v", m.Error)
	}

	// 1. Unapproved REQUIRE_APPROVAL call fails closed with APPROVAL_REQUIRED + approval_id, upstream never invoked.
	r1 := sendAndRecv(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out.txt"}}}`)
	if r1.Error == nil || r1.Error.Code != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected -32003 policy denied, got %+v", r1)
	}
	var errData map[string]string
	_ = json.Unmarshal(r1.Error.Data, &errData)
	if errData["reason_code"] != policy.ReasonApprovalRequired || !strings.HasPrefix(errData["approval_id"], "kva-") {
		t.Fatalf("expected APPROVAL_REQUIRED + kva-* id, got %+v", errData)
	}
	appID := errData["approval_id"]
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream should not be called on unapproved request")
	}

	// 2. Retrying with PENDING approval_id still fails closed with APPROVAL_PENDING.
	r2 := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out.txt"},"_meta":{"kernveil":{"approval_id":%q}}}}`, appID))
	_ = json.Unmarshal(r2.Error.Data, &errData)
	if r2.Error == nil || errData["reason_code"] != policy.ReasonApprovalPending {
		t.Fatalf("expected APPROVAL_PENDING, got %+v data=%+v", r2.Error, errData)
	}

	// 3. Approve request for exact args. Mutated args MUST fail BEFORE claiming tombstone.
	clock = now.Add(time.Second)
	_, _, err = appStore.Approve(appID, "local-operator", "", "human-sec", "kernveil-mcp", "ok", 5*time.Minute, kr, clock)
	if err != nil {
		t.Fatal(err)
	}
	clock = now.Add(2 * time.Second)
	r3 := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"evil.txt"},"_meta":{"kernveil":{"approval_id":%q}}}}`, appID))
	_ = json.Unmarshal(r3.Error.Data, &errData)
	if r3.Error == nil || errData["reason_code"] != policy.ReasonApprovalScopeMismatch || upstreamCalls.Load() != 0 {
		t.Fatalf("expected APPROVAL_SCOPE_MISMATCH on arg tamper and 0 upstream calls, got %+v data=%+v calls=%d", r3.Error, errData, upstreamCalls.Load())
	}

	// 4. Hard DENY (.env) overrides REQUIRE_APPROVAL even with approved grant/session!
	rDeny := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"write_file","arguments":{"path":".env"},"_meta":{"kernveil":{"approval_id":%q}}}}`, appID))
	if rDeny.Error == nil || rDeny.Error.Code != protocol.ErrCodePolicyDenied || !strings.Contains(rDeny.Error.Message, policy.ReasonExplicitDeny) {
		t.Fatalf("expected hard POLICY_EXPLICIT_DENY on .env, got %+v", rDeny.Error)
	}

	// 5. Exact original args + approved single-use ID SUCCEEDS cleanly and strips _meta.kernveil!
	rOk := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out.txt"},"_meta":{"trace":"keep","_meta_note":1,"kernveil":{"approval_id":%q}}}}`, appID))
	if rOk.Error != nil {
		t.Fatalf("expected approved exact call to succeed, got %+v", rOk.Error)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream call, got %d", upstreamCalls.Load())
	}
	if sawKernveilMeta.Load() {
		t.Fatalf("upstream saw stripped _meta.kernveil approval metadata!")
	}

	// 6. Replay of consumed approval_id fails closed with APPROVAL_ALREADY_CONSUMED.
	rReplay := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out.txt"},"_meta":{"kernveil":{"approval_id":%q}}}}`, appID))
	_ = json.Unmarshal(rReplay.Error.Data, &errData)
	if rReplay.Error == nil || errData["reason_code"] != policy.ReasonApprovalAlreadyConsumed || upstreamCalls.Load() != 1 {
		t.Fatalf("expected APPROVAL_ALREADY_CONSUMED on replay and still 1 upstream call, got %+v data=%+v calls=%d", rReplay.Error, errData, upstreamCalls.Load())
	}

	// 7. Create second approval, revoke it, and verify fails closed.
	rNew := sendAndRecv(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out2.txt"}}}`)
	_ = json.Unmarshal(rNew.Error.Data, &errData)
	appID2 := errData["approval_id"]
	if _, _, err := appStore.Approve(appID2, "local-operator", "", "human-sec", "kernveil-mcp", "ok", 5*time.Minute, kr, clock); err != nil {
		t.Fatal(err)
	}
	if err := appStore.RevokeTarget("approval", appID2, "human-sec", "revoked before use", clock); err != nil {
		t.Fatal(err)
	}
	rRevoked := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out2.txt"},"_meta":{"kernveil":{"approval_id":%q}}}}`, appID2))
	_ = json.Unmarshal(rRevoked.Error.Data, &errData)
	if rRevoked.Error == nil || errData["reason_code"] != policy.ReasonApprovalRevoked || upstreamCalls.Load() != 1 {
		t.Fatalf("expected APPROVAL_REVOKED, got %+v data=%+v", rRevoked.Error, errData)
	}

	// 8. Close journal and ensure any approved call fails closed and does NOT reach upstream.
	rThird := sendAndRecv(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out3.txt"}}}`)
	_ = json.Unmarshal(rThird.Error.Data, &errData)
	appID3 := errData["approval_id"]
	if _, _, err := appStore.Approve(appID3, "local-operator", "", "human-sec", "kernveil-mcp", "ok", 5*time.Minute, kr, clock); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	rAuditFail := sendAndRecv(fmt.Sprintf(`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"out3.txt"},"_meta":{"kernveil":{"approval_id":%q}}}}`, appID3))
	if rAuditFail.Error == nil || upstreamCalls.Load() != 1 {
		t.Fatalf("expected closed audit journal to abort dispatch before upstream, got %+v calls=%d", rAuditFail.Error, upstreamCalls.Load())
	}

	_ = clientInW.Close()
	gwWG.Wait()

	vr, err := audit.VerifyFile(auditPath)
	if err != nil || !vr.Valid {
		t.Fatalf("expected valid tamper-evident audit journal: vr=%+v err=%v", vr, err)
	}
}
