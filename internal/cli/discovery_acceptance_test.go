package cli_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/cli"
)

// TestHelperProcessMCP is not a real test: when re-executed with the helper env var it
// acts as a synthetic stdio MCP server for CLI discovery acceptance testing.
func TestHelperProcessMCP(t *testing.T) {
	if os.Getenv("KERNVEIL_HELPER_MCP") != "1" {
		t.Skip("helper only")
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(line, &req); err != nil || len(req.ID) == 0 {
			continue
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2026-07-28",
				"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
				"serverInfo":      map[string]any{"name": "kernveil-cli-helper", "version": "1"},
			}
		case "tools/list":
			result = map[string]any{"tools": []map[string]any{
				{"name": "echo", "description": "echo", "inputSchema": map[string]any{"type": "object"}},
				{"name": "read", "description": "read", "inputSchema": map[string]any{"type": "object"}},
			}}
		default:
			out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
			fmt.Println(string(out))
			continue
		}
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		fmt.Println(string(out))
	}
}

func helperCommand(t *testing.T) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	return []string{exe, "-test.run=TestHelperProcessMCP"}
}

func discoveryConfig(t *testing.T, dir string) string {
	t.Helper()
	cfg := `{
	  "schema_version": 1,
	  "mode": "GATEWAY",
	  "policy_version": "test.v1",
	  "audit": {"path": "` + filepath.ToSlash(filepath.Join(dir, "audit.jsonl")) + `", "mandatory": true},
	  "gateway": {
	    "server_id": "cli-srv",
	    "max_message_bytes": 1048576,
	    "max_json_depth": 32,
	    "max_in_flight_requests": 8,
	    "request_timeout_ms": 5000,
	    "shutdown_grace_ms": 2000,
	    "allowed_protocol_versions": ["2026-07-28"]
	  },
	  "execution": {"allowed_env": ["PATH", "KERNVEIL_HELPER_MCP", "TEMP", "TMP", "SYSTEMROOT", "WINDIR"]},
	  "policy": {"default_action": "DENY", "rules": []},
	  "supply_chain": {"min_package_age_days": 90, "http_timeout_ms": 10000, "max_response_bytes": 4194304},
	  "trust": {"path": "` + filepath.ToSlash(filepath.Join(dir, "trust.json")) + `"}
	}`
	path := filepath.Join(dir, "kernveil.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func withHelperEnv() []string {
	return append(os.Environ(), "KERNVEIL_HELPER_MCP=1")
}

func TestCLI_ToolsListAndInspectAcceptance(t *testing.T) {
	dir := t.TempDir()
	cfgPath := discoveryConfig(t, dir)
	cmd := helperCommand(t)

	var out, errOut bytes.Buffer
	args := append([]string{"tools", "list", "--config", cfgPath, "--json", "--"}, cmd...)
	code := cli.Run(t.Context(), args, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Environ: withHelperEnv()})
	if code != cli.ExitOK {
		t.Fatalf("tools list failed: %d stderr=%s", code, errOut.String())
	}
	var res struct {
		Generation uint64 `json:"catalog_generation"`
		Complete   bool   `json:"catalog_complete"`
		Tools      []struct {
			Name        string `json:"name"`
			Fingerprint string `json:"fingerprint"`
		} `json:"tools"`
		ToolStates map[string]string `json:"tool_trust_states"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid JSON: %v (%s)", err, out.String())
	}
	if len(res.Tools) != 2 || !res.Complete || res.Generation == 0 {
		t.Fatalf("unexpected discovery result: %+v", res)
	}
	if res.ToolStates["echo"] != "UNKNOWN" {
		t.Fatalf("expected UNKNOWN trust state for undiscovered enrollment, got %v", res.ToolStates)
	}

	// Enroll the discovered echo fingerprint and confirm inspection reports TRUSTED.
	trustPath := filepath.Join(dir, "trust.json")
	var echoFP string
	for _, tool := range res.Tools {
		if tool.Name == "echo" {
			echoFP = tool.Fingerprint
		}
	}
	var enrollOut, enrollErr bytes.Buffer
	code = cli.Run(t.Context(), []string{"trust", "enroll", "--trust", trustPath,
		"--server", "cli-srv", "--tool", "echo", "--fingerprint", echoFP},
		cli.IO{Stdin: strings.NewReader(""), Stdout: &enrollOut, Stderr: &enrollErr, Environ: os.Environ()})
	if code != cli.ExitOK {
		t.Fatalf("enroll failed: %d %s", code, enrollErr.String())
	}

	out.Reset()
	errOut.Reset()
	args = append([]string{"tools", "inspect", "--config", cfgPath, "--tool", "echo", "--json", "--"}, cmd...)
	code = cli.Run(t.Context(), args, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Environ: withHelperEnv()})
	if code != cli.ExitOK {
		t.Fatalf("tools inspect failed: %d stderr=%s", code, errOut.String())
	}
	var inspect map[string]any
	if err := json.Unmarshal(out.Bytes(), &inspect); err != nil {
		t.Fatalf("invalid inspect JSON: %v", err)
	}
	if inspect["trust_state"] != "TRUSTED" {
		t.Fatalf("expected TRUSTED state, got %v", inspect["trust_state"])
	}
	if inspect["fingerprint"] != echoFP {
		t.Fatalf("inspect fingerprint mismatch")
	}

	// Unknown tool inspection must fail safely.
	out.Reset()
	code = cli.Run(t.Context(), append([]string{"tools", "inspect", "--config", cfgPath, "--tool", "missing", "--json", "--"}, cmd...),
		cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &strings.Builder{}, Environ: withHelperEnv()})
	if code != cli.ExitRuntimeError {
		t.Fatalf("expected runtime error for unknown tool, got %d", code)
	}
}
