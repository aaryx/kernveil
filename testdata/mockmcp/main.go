// Command mockmcp is a standalone synthetic stdio MCP server fixture for local KERNVEIL demonstrations.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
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
				"serverInfo":      map[string]any{"name": "kernveil-synthetic-mockmcp", "version": "0.1.0"},
			}
		case "ping":
			res = map[string]any{}
		case "tools/list":
			res = map[string]any{
				"tools": []map[string]any{
					{
						"name":        "fs_read",
						"description": "Synthetic workspace read tool",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}},
					},
					{
						"name":        "shell_exec",
						"description": "Synthetic dangerous shell execution tool",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"cmd": map[string]any{"type": "string"}}},
					},
				},
			}
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			res = map[string]any{
				"content": []map[string]any{{"type": "text", "text": fmt.Sprintf("synthetic upstream executed %s", p.Name)}},
				"isError": false,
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
