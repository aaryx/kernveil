package protocol_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/protocol"
)

func TestValidTransitionMatrix(t *testing.T) {
	valid := [][2]string{
		{protocol.StateCreated, protocol.StateInitializing},
		{protocol.StateInitializing, protocol.StateInitialized},
		{protocol.StateInitialized, protocol.StateReady},
		{protocol.StateReady, protocol.StateClosing},
		{protocol.StateClosing, protocol.StateClosed},
		{protocol.StateCreated, protocol.StateFailed},
		{protocol.StateFailed, protocol.StateClosed},
	}
	for _, tr := range valid {
		if !protocol.ValidTransition(tr[0], tr[1]) {
			t.Fatalf("expected valid transition %s -> %s", tr[0], tr[1])
		}
	}
	invalid := [][2]string{
		{protocol.StateCreated, protocol.StateReady},
		{protocol.StateInitializing, protocol.StateReady},
		{protocol.StateReady, protocol.StateInitializing},
		{protocol.StateClosed, protocol.StateReady},
		{protocol.StateClosed, protocol.StateClosed},
		{"BOGUS", protocol.StateReady},
	}
	for _, tr := range invalid {
		if protocol.ValidTransition(tr[0], tr[1]) {
			t.Fatalf("expected invalid transition %s -> %s", tr[0], tr[1])
		}
	}
}

func TestEncodingErrors(t *testing.T) {
	if _, err := protocol.EncodeMessage(nil); err == nil {
		t.Fatal("expected nil message error")
	}
	msg := &protocol.Message{ID: json.RawMessage(`1`), Result: json.RawMessage(`"ok"`)}
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"jsonrpc":"2.0"`) {
		t.Fatalf("missing jsonrpc version: %s", b)
	}
	if _, err := protocol.NewErrorResponse(nil, -32600, "bad", make(chan int)); err == nil {
		t.Fatal("expected marshal error for unsupported data")
	}
	if _, err := protocol.NewResultResponse(json.RawMessage(`1`), make(chan int)); err == nil {
		t.Fatal("expected marshal error for unsupported result")
	}
}

func TestReadLineBoundedBranches(t *testing.T) {
	if _, err := protocol.ReadLineBounded(bufio.NewReader(strings.NewReader("")), 0); err == nil {
		t.Fatal("expected rejection of non-positive maxBytes")
	}
	// EOF with no bytes.
	if _, err := protocol.ReadLineBounded(bufio.NewReader(strings.NewReader("")), 64); err == nil {
		t.Fatal("expected EOF")
	}
	// Final line without trailing newline.
	line, err := protocol.ReadLineBounded(bufio.NewReader(strings.NewReader(`{"a":1}`)), 64)
	if err != nil || string(line) != `{"a":1}` {
		t.Fatalf("unterminated line handling failed: %q %v", line, err)
	}
	// Oversized line.
	if _, err := protocol.ReadLineBounded(bufio.NewReader(strings.NewReader(strings.Repeat("x", 200)+"\n")), 64); err == nil {
		t.Fatal("expected frame-too-large")
	}
}

func TestMessageClassification(t *testing.T) {
	cases := []struct {
		name     string
		msg      protocol.Message
		wantReq  bool
		wantNote bool
		wantResp bool
	}{
		{"request", protocol.Message{Method: "m", ID: json.RawMessage(`1`)}, true, false, false},
		{"notification", protocol.Message{Method: "m"}, false, true, false},
		{"result", protocol.Message{ID: json.RawMessage(`1`), Result: json.RawMessage(`{}`)}, false, false, true},
		{"error", protocol.Message{ID: json.RawMessage(`1`), Error: &protocol.RPCError{Code: 1}}, false, false, true},
	}
	for _, tc := range cases {
		m := tc.msg
		if m.IsRequest() != tc.wantReq || m.IsNotification() != tc.wantNote || m.IsResponse() != tc.wantResp {
			t.Fatalf("%s classification mismatch", tc.name)
		}
	}
	// String vs numeric IDs must not collide.
	s := protocol.Message{ID: json.RawMessage(`"1"`)}
	n := protocol.Message{ID: json.RawMessage(`1`)}
	if s.IDKey() == n.IDKey() {
		t.Fatal("string and numeric ids collided")
	}
}

func TestParseMessageRejectsNullIDExceptErrorResponses(t *testing.T) {
	if _, err := protocol.ParseMessage([]byte(`{"jsonrpc":"2.0","id":null,"method":"ping"}`), 1024, 8); err == nil {
		t.Fatal("expected null request id rejection")
	}
	if _, err := protocol.ParseMessage([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`), 1024, 8); err != nil {
		t.Fatalf("null error-response id must remain accepted: %v", err)
	}
	if _, err := protocol.ParseMessage([]byte(`[{"jsonrpc":"2.0"}]`), 1024, 8); err == nil {
		t.Fatal("expected batch array rejection")
	}
	if _, err := protocol.ParseMessage(bytes.Repeat([]byte("x"), 10), 1024, 8); err == nil {
		t.Fatal("expected non-object rejection")
	}
}
