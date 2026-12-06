package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/authorization"
	"github.com/aaryx/kernveil/internal/capabilitytoken"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/protocol"
)

func TestGateway_M081_MetaExtractionAndClosedUpstreamErrors(t *testing.T) {
	// extractAndStripKernveilMeta handles absent/null, invalid object, invalid token, and valid stripping.
	if id, tok, san, err := extractAndStripKernveilMeta([]byte(`{}`), nil); err != nil || id != "" || tok != nil || san != nil {
		t.Fatalf("nil meta unexpected: %v %q", err, id)
	}
	if _, _, _, err := extractAndStripKernveilMeta([]byte(`{}`), []byte(`123`)); err == nil {
		t.Fatal("expected non-object _meta error")
	}
	if _, _, _, err := extractAndStripKernveilMeta([]byte(`{"_meta":{"kernveil":{"unknown":1}}}`), []byte(`{"kernveil":{"unknown":1}}`)); err == nil {
		t.Fatal("expected unknown kernveil meta field rejection")
	}

	rawParams := []byte(`{"name":"t","arguments":{},"_meta":{"kernveil":{"approval_id":"kva-1"},"other":true}}`)
	rawMeta := []byte(`{"kernveil":{"approval_id":"kva-1"},"other":true}`)
	id, tok, san, err := extractAndStripKernveilMeta(rawParams, rawMeta)
	if err != nil || id != "kva-1" || tok != nil || strings.Contains(string(san), "kernveil") || !strings.Contains(string(san), `"other":true`) {
		t.Fatalf("extractAndStripKernveilMeta failed: id=%q err=%v san=%s", id, err, string(san))
	}

	// Stripping only-kernveil _meta removes _meta completely.
	rawParamsOnly := []byte(`{"name":"t","_meta":{"kernveil":{"approval_id":"kva-2"}}}`)
	rawMetaOnly := []byte(`{"kernveil":{"approval_id":"kva-2"}}`)
	_, _, sanOnly, err := extractAndStripKernveilMeta(rawParamsOnly, rawMetaOnly)
	if err != nil || strings.Contains(string(sanOnly), `"_meta"`) {
		t.Fatalf("expected _meta removed when empty: %s (%v)", string(sanOnly), err)
	}

	// writeUpstream / writeUpstreamNonBlocking refuse after upOutClosed=true.
	g := &Gateway{
		cfg:     config.DefaultConfig(),
		upOutCh: make(chan []byte, 1),
	}
	g.upOutClosed.Store(true)
	msg := &protocol.Message{JSONRPC: protocol.JSONRPCVersion, Method: "ping"}
	if err := g.writeUpstream(msg); err != io.ErrClosedPipe {
		t.Fatalf("expected io.ErrClosedPipe on writeUpstream, got %v", err)
	}
	if err := g.writeUpstreamNonBlocking(msg); err != io.ErrClosedPipe {
		t.Fatalf("expected io.ErrClosedPipe on writeUpstreamNonBlocking, got %v", err)
	}
	// Non-blocking drops cleanly when queue is full.
	g.upOutClosed.Store(false)
	g.upOutCh <- []byte("full")
	if err := g.writeUpstreamNonBlocking(msg); err != nil {
		t.Fatalf("unexpected error on full queue non-blocking write: %v", err)
	}

	_ = authorization.Decision{}
	_ = approval.ApprovalRequest{}
	_ = capabilitytoken.Token{}
	_ = identity.DomainMCP
	_ = keyring.AlgorithmEd25519
	_ = json.RawMessage(nil)
}

func TestGateway_M081_ObserveToolsListAndAuditHelpers(t *testing.T) {
	tmp := t.TempDir()
	jPath := filepath.Join(tmp, "audit.jsonl")
	j, err := audit.OpenJournal(jPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	cfg := config.DefaultConfig()
	cfg.Audit.Path = jPath
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var outBuf, errBuf bytes.Buffer
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close(); _ = pr.Close() }()
	gw, err := New(cfg, eng, j, strings.NewReader(""), &outBuf, &errBuf, &PipeEndpoint{
		In:  pw,
		Out: pr,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. observeToolsList rejects malformed tools/list result and audits CATALOG_DECODE_REJECTED.
	gw.observeToolsList([]byte(`{"tools":"not-array"}`))
	// Valid empty tools/list observes cleanly.
	gw.observeToolsList([]byte(`{"tools":[]}`))

	// 2. isToolResultError, auditField, auditGen, sendClientErrorData helpers.
	if !isToolResultError([]byte(`{"isError":true}`)) || isToolResultError([]byte(`{"isError":false}`)) {
		t.Fatal("isToolResultError mismatch")
	}
	var nilAuth *AuthorizationRecord
	if auditField(nilAuth, func(a *AuthorizationRecord) string { return a.KeyID }) != "" || auditGen(nilAuth) != 0 {
		t.Fatal("nil AuthorizationRecord helper mismatch")
	}
	rec := &AuthorizationRecord{KeyID: "kid-1", CatalogGeneration: 7}
	if auditField(rec, func(a *AuthorizationRecord) string { return a.KeyID }) != "kid-1" || auditGen(rec) != 7 {
		t.Fatal("non-nil AuthorizationRecord helper mismatch")
	}
	_ = gw.sendClientErrorData(json.RawMessage("1"), protocol.ErrCodeInvalidRequest, "bad", map[string]any{"detail": "x"})
	if !strings.Contains(outBuf.String(), `"detail":"x"`) {
		t.Fatalf("expected error data written to client out, got %s", outBuf.String())
	}
}

func TestGateway_M081_ToolsCallIsErrorAndRPCErrorAudited(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeMonitor
	cfg.Audit.Path = filepath.Join(t.TempDir(), "audit.jsonl")
	eng, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	j, err := audit.OpenJournal(cfg.Audit.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Close() }()

	cInR, cInW := io.Pipe()
	cOutR, cOutW := io.Pipe()
	uInR, uInW := io.Pipe()
	uOutR, uOutW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	gw, err := New(cfg, eng, j, cInR, cOutW, io.Discard, &PipeEndpoint{In: uInW, Out: uOutR})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		defer cOutW.Close()
		done <- gw.Run(ctx)
	}()

	// Fake upstream handles initialize, tools/list, and responds to tools/call #2 (isError:true) and #3 (JSON-RPC error).
	go func() {
		defer uOutW.Close()
		buf := make([]byte, 4096)
		var acc string
		for {
			n, rerr := uInR.Read(buf)
			if n > 0 {
				acc += string(buf[:n])
				for strings.Contains(acc, "\n") {
					idx := strings.IndexByte(acc, '\n')
					line := acc[:idx]
					acc = acc[idx+1:]
					msg, perr := protocol.ParseMessage([]byte(line), 4096, 32)
					if perr != nil || !msg.IsRequest() {
						continue
					}
					var resp *protocol.Message
					switch msg.Method {
					case "initialize":
						resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2026-07-28"})
					case "tools/list":
						resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"tools": []map[string]any{{"name": "t1"}, {"name": "t2"}}})
					case "tools/call":
						if strings.Contains(string(msg.Params), `"t1"`) {
							resp, _ = protocol.NewResultResponse(msg.ID, map[string]any{"isError": true, "content": []any{}})
						} else {
							resp = &protocol.Message{
								JSONRPC: protocol.JSONRPCVersion,
								ID:      msg.ID,
								Error:   &protocol.RPCError{Code: -32000, Message: "boom"},
							}
						}
					}
					if resp != nil {
						if enc, eerr := protocol.EncodeMessage(resp); eerr == nil {
							_, _ = uOutW.Write(append(enc, '\n'))
						}
					}
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Synchronous line reader over cOutR so each MCP lifecycle phase completes cleanly with zero races.
	outCh := make(chan string, 16)
	go func() {
		defer close(outCh)
		br := bufio.NewReader(cOutR)
		for {
			line, rerr := br.ReadString('\n')
			if line != "" {
				outCh <- line
			}
			if rerr != nil {
				return
			}
		}
	}()
	nextReply := func() string {
		t.Helper()
		select {
		case l, ok := <-outCh:
			if !ok {
				t.Fatal("client pipe closed early")
			}
			return l
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for gateway client response")
			return ""
		}
	}

	_, _ = cInW.Write([]byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}` + "\n"))
	if r := nextReply(); !strings.Contains(r, `"protocolVersion"`) {
		t.Fatalf("unexpected initialize reply: %s", r)
	}
	_, _ = cInW.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	_, _ = cInW.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}` + "\n"))
	if r := nextReply(); !strings.Contains(r, `"tools"`) {
		t.Fatalf("unexpected tools/list reply: %s", r)
	}
	_, _ = cInW.Write([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t1","arguments":{}}}` + "\n"))
	if r := nextReply(); !strings.Contains(r, `"isError":true`) {
		t.Fatalf("unexpected tools/call #2 reply: %s", r)
	}
	_, _ = cInW.Write([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"t2","arguments":{}}}` + "\n"))
	if r := nextReply(); !strings.Contains(r, `"boom"`) {
		t.Fatalf("unexpected tools/call #3 reply: %s", r)
	}

	_ = cInW.Close()
	_ = cOutR.Close()
	_ = uInR.Close()
	gwErr := <-done
	_ = gwErr

	recs, err := audit.ListFile(cfg.Audit.Path, 0)
	if err != nil || len(recs) < 2 {
		t.Fatalf("expected >=2 audit records, got %d (err=%v gwErr=%v)", len(recs), err, gwErr)
	}
	foundToolErr, foundRPCErr := false, false
	for _, r := range recs {
		if r.ReasonCode == "UPSTREAM_TOOL_IS_ERROR" {
			foundToolErr = true
		}
		if r.ReasonCode == "UPSTREAM_RPC_ERR_-32000" {
			foundRPCErr = true
		}
	}
	if !foundToolErr || !foundRPCErr {
		t.Fatalf("expected UPSTREAM_TOOL_IS_ERROR and UPSTREAM_RPC_ERR_-32000 in %+v", recs)
	}
}
