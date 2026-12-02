// Command confinedmcp is a minimal controlled synthetic stdio MCP server used strictly for
// local kernel-confined MCP integration tests (attempting actual file reads, writes, and
// loopback network dials when permitted or challenged inside a CONFINED boundary).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(line, &req); err != nil || len(req.ID) == 0 {
			continue
		}
		var res any
		switch req.Method {
		case "initialize":
			res = map[string]any{
				"protocolVersion": "2026-07-28",
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
				"serverInfo":      map[string]any{"name": "kernveil-confined-probe-mcp", "version": "0.1.0"},
			}
		case "ping":
			res = map[string]any{}
		case "tools/list":
			res = map[string]any{
				"tools": []map[string]any{
					{
						"name":        "probe_read",
						"description": "Read a file inside kernel boundary and report outcome",
						"inputSchema": map[string]any{
							"type":       "object",
							"properties": map[string]any{"path": map[string]any{"type": "string"}},
							"required":   []string{"path"},
						},
					},
					{
						"name":        "probe_write",
						"description": "Write content to a path inside kernel boundary",
						"inputSchema": map[string]any{
							"type":       "object",
							"properties": map[string]any{"path": map[string]any{"type": "string"}, "data": map[string]any{"type": "string"}},
							"required":   []string{"path", "data"},
						},
					},
					{
						"name":        "probe_dial",
						"description": "Attempt TCP connection to a host listener",
						"inputSchema": map[string]any{
							"type":       "object",
							"properties": map[string]any{"addr": map[string]any{"type": "string"}},
							"required":   []string{"addr"},
						},
					},
					{
						"name":        "shell_exec",
						"description": "Policy-denied tool",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"cmd": map[string]any{"type": "string"}}},
					},
				},
			}
		case "tools/call":
			var p struct {
				Name      string            `json:"name"`
				Arguments map[string]string `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			var text string
			isErr := false
			switch p.Name {
			case "probe_read":
				b, err := os.ReadFile(p.Arguments["path"])
				if err != nil {
					text = "ERR:" + err.Error()
					isErr = true
				} else {
					text = "OK:" + string(b)
				}
			case "probe_write":
				err := os.WriteFile(p.Arguments["path"], []byte(p.Arguments["data"]), 0o600)
				if err != nil {
					text = "ERR:" + err.Error()
					isErr = true
				} else {
					text = "WROTE:" + p.Arguments["path"]
				}
			case "probe_dial":
				c, err := net.DialTimeout("tcp", p.Arguments["addr"], 500*time.Millisecond)
				if err != nil {
					text = "ERR:" + err.Error()
					isErr = true
				} else {
					_ = c.Close()
					text = "CONNECTED:" + p.Arguments["addr"]
				}
			default:
				text = "EXECUTED:" + p.Name
			}
			res = map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			}
		default:
			out, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error":   map[string]any{"code": -32601, "message": "method not found"},
			})
			fmt.Println(string(out))
			continue
		}
		out, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  res,
		})
		fmt.Println(string(out))
	}
}
