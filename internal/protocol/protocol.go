// Package protocol implements bounded JSON-RPC 2.0 and MCP wire framing and validation.
package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/kernveil/kernveil/internal/config"
)

const (
	JSONRPCVersion = "2.0"

	ErrCodeParseError     = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternalError  = -32603
	ErrCodePolicyDenied   = -32003

	// Explicit MCP session lifecycle states.
	StateCreated      = "CREATED"
	StateInitializing = "INITIALIZING"
	StateInitialized  = "INITIALIZED"
	StateReady        = "READY"
	StateClosing      = "CLOSING"
	StateClosed       = "CLOSED"
	StateFailed       = "FAILED"

	// StateUninitialized is retained as a compatibility alias for the initial state.
	StateUninitialized = StateCreated
)

var ErrFrameTooLarge = errors.New("mcp frame exceeds max_message_bytes")

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Message represents a validated JSON-RPC 2.0 frame.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// HasID reports whether the message carries an explicit non-empty ID.
func (m *Message) HasID() bool {
	return len(bytes.TrimSpace(m.ID)) > 0
}

// IsRequest reports whether the message is a JSON-RPC request (method + id).
func (m *Message) IsRequest() bool {
	return m.Method != "" && m.HasID()
}

// IsNotification reports whether the message is a JSON-RPC notification (method, no id).
func (m *Message) IsNotification() bool {
	return m.Method != "" && !m.HasID()
}

// IsResponse reports whether the message is a JSON-RPC result or error response.
func (m *Message) IsResponse() bool {
	return m.Method == "" && m.HasID() && (len(m.Result) > 0 || m.Error != nil)
}

// IDKey returns a canonical string key distinguishing JSON string IDs from number IDs.
func (m *Message) IDKey() string {
	trimmed := bytes.TrimSpace(m.ID)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '"' {
		return "s:" + string(trimmed)
	}
	return "n:" + string(trimmed)
}

// ReadLineBounded reads a single newline-delimited JSON-RPC frame up to maxBytes.
// Returns io.EOF only when zero bytes were read before EOF.
func ReadLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be positive")
	}
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(line)+len(frag) > maxBytes {
			// Drain remaining bytes of oversized line up to next newline or bounded limit so stream state is explicit.
			if errors.Is(err, bufio.ErrBufferFull) {
				drainLine(r, maxBytes)
			}
			return nil, ErrFrameTooLarge
		}
		line = append(line, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(line) == 0 {
				return nil, io.EOF
			}
			break
		}
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

func drainLine(r *bufio.Reader, limit int) {
	total := 0
	for total < limit*2 {
		frag, err := r.ReadSlice('\n')
		total += len(frag)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// ParseMessage strictly validates and parses a single JSON-RPC 2.0 frame.
func ParseMessage(line []byte, maxBytes, maxDepth int) (*Message, error) {
	if len(line) == 0 {
		return nil, errors.New("empty json-rpc frame")
	}
	if maxBytes > 0 && len(line) > maxBytes {
		return nil, ErrFrameTooLarge
	}
	if !utf8.Valid(line) {
		return nil, errors.New("frame is not valid UTF-8")
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("json-rpc message must be a JSON object (batch arrays unsupported)")
	}
	if err := config.ValidateJSONStrict(trimmed, maxDepth); err != nil {
		return nil, err
	}

	var msg Message
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&msg); err != nil {
		return nil, fmt.Errorf("invalid json-rpc structure: %w", err)
	}
	if msg.JSONRPC != JSONRPCVersion {
		return nil, fmt.Errorf("unsupported jsonrpc version %q", msg.JSONRPC)
	}

	hasMethod := msg.Method != ""
	hasResult := len(bytes.TrimSpace(msg.Result)) > 0
	hasError := msg.Error != nil

	if msg.HasID() {
		allowNullID := !hasMethod && hasError && !hasResult
		if err := validateID(msg.ID, allowNullID); err != nil {
			return nil, err
		}
	}

	if hasMethod {
		if hasResult || hasError {
			return nil, errors.New("json-rpc message cannot have both method and result/error")
		}
		if strings.TrimSpace(msg.Method) == "" {
			return nil, errors.New("json-rpc method cannot be whitespace")
		}
		return &msg, nil
	}

	if !msg.HasID() {
		return nil, errors.New("json-rpc response requires id")
	}
	if hasResult == hasError {
		return nil, errors.New("json-rpc response must have exactly one of result or error")
	}
	return &msg, nil
}

func validateID(raw json.RawMessage, allowNull bool) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("empty id")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		if allowNull {
			return nil
		}
		return errors.New("json-rpc id must not be null in MCP")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("invalid string id: %w", err)
		}
		return nil
	}
	if (trimmed[0] >= '0' && trimmed[0] <= '9') || trimmed[0] == '-' {
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return fmt.Errorf("invalid numeric id: %w", err)
		}
		return nil
	}
	return errors.New("json-rpc id must be string or number")
}

// EncodeMessage encodes a Message as single-line UTF-8 JSON without trailing newline.
func EncodeMessage(msg *Message) ([]byte, error) {
	if msg == nil {
		return nil, errors.New("nil message")
	}
	if msg.JSONRPC == "" {
		msg.JSONRPC = JSONRPCVersion
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(b, '\n') >= 0 || bytes.IndexByte(b, '\r') >= 0 {
		return nil, errors.New("encoded json-rpc frame contains illegal newline")
	}
	return b, nil
}

// NewErrorResponse constructs a JSON-RPC 2.0 error response bound to rawID.
func NewErrorResponse(rawID json.RawMessage, code int, message string, data any) (*Message, error) {
	var rawData json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		rawData = b
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      append(json.RawMessage(nil), rawID...),
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    rawData,
		},
	}, nil
}

// NewResultResponse constructs a JSON-RPC 2.0 success response bound to rawID.
func NewResultResponse(rawID json.RawMessage, result any) (*Message, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      append(json.RawMessage(nil), rawID...),
		Result:  b,
	}, nil
}

// ValidTransition reports whether a session state transition is legal.
// Invalid transitions must never silently authorize actions.
func ValidTransition(from, to string) bool {
	switch from {
	case StateCreated:
		return to == StateInitializing || to == StateFailed || to == StateClosed
	case StateInitializing:
		return to == StateInitialized || to == StateFailed || to == StateClosed
	case StateInitialized:
		return to == StateReady || to == StateFailed || to == StateClosed
	case StateReady:
		return to == StateClosing || to == StateFailed || to == StateClosed
	case StateClosing:
		return to == StateClosed || to == StateFailed
	case StateFailed:
		return to == StateClosed
	case StateClosed:
		return false
	default:
		return false
	}
}

// IsAllowedProtocolVersion checks whether v is explicitly permitted.
func IsAllowedProtocolVersion(v string, allowed []string) bool {
	for _, a := range allowed {
		if a == v {
			return true
		}
	}
	return false
}
