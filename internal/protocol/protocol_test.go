package protocol_test

import (
	"bufio"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/protocol"
)

func TestParseMessage_ValidAndIDDistinction(t *testing.T) {
	numReq, err := protocol.ParseMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), 4096, 16)
	if err != nil {
		t.Fatalf("numReq error: %v", err)
	}
	strReq, err := protocol.ParseMessage([]byte(`{"jsonrpc":"2.0","id":"1","method":"tools/list"}`), 4096, 16)
	if err != nil {
		t.Fatalf("strReq error: %v", err)
	}
	if numReq.IDKey() == strReq.IDKey() {
		t.Fatalf("numeric 1 and string \"1\" collided: %q", numReq.IDKey())
	}

	notif, err := protocol.ParseMessage([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), 4096, 16)
	if err != nil || !notif.IsNotification() {
		t.Fatalf("expected notification, got msg=%+v err=%v", notif, err)
	}

	errResp, err := protocol.ParseMessage([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`), 4096, 16)
	if err != nil || !errResp.IsResponse() {
		t.Fatalf("expected error response with null id to parse per JSON-RPC 2.0, got msg=%+v err=%v", errResp, err)
	}
}

func TestParseMessage_RejectsMalformedAndAdversarial(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"empty", ""},
		{"batch_array", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`},
		{"wrong_jsonrpc_version", `{"jsonrpc":"1.0","id":1,"method":"ping"}`},
		{"null_id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`},
		{"bool_id", `{"jsonrpc":"2.0","id":true,"method":"ping"}`},
		{"duplicate_keys", `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`},
		{"both_method_and_result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`},
		{"response_without_id", `{"jsonrpc":"2.0","result":{}}`},
		{"unknown_top_level_field", `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`},
		{"deep_nesting", `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":{"b":{"c":{"d":{"e":1}}}}}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := protocol.ParseMessage([]byte(tc.line), 4096, 4); err == nil {
				t.Fatalf("expected ParseMessage to reject %s", tc.name)
			}
		})
	}
}

func TestReadLineBounded_OversizedFrame(t *testing.T) {
	big := strings.Repeat("a", 2048) + "\n" + `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	r := bufio.NewReader(strings.NewReader(big))

	if _, err := protocol.ReadLineBounded(r, 1024); err != protocol.ErrFrameTooLarge {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
	next, err := protocol.ReadLineBounded(r, 1024)
	if err != nil {
		t.Fatalf("expected clean recovery on next line, got %v", err)
	}
	if _, err := protocol.ParseMessage(next, 1024, 16); err != nil {
		t.Fatalf("next frame failed to parse: %v", err)
	}
}

func FuzzParseMessage(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","method":"pong"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := protocol.ParseMessage(data, 64*1024, 16)
		if err == nil {
			if msg.JSONRPC != protocol.JSONRPCVersion {
				t.Fatalf("unexpected jsonrpc version: %q", msg.JSONRPC)
			}
			if _, encErr := protocol.EncodeMessage(msg); encErr != nil {
				t.Fatalf("parsed message failed re-encode: %v", encErr)
			}
		}
	})
}

func BenchmarkParseMessage(b *testing.B) {
	frame := []byte(`{"jsonrpc":"2.0","id":"req-42","method":"tools/call","params":{"name":"fs_read","arguments":{"path":"./workspace/main.go"}}}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := protocol.ParseMessage(frame, 1<<20, 32); err != nil {
			b.Fatal(err)
		}
	}
}
