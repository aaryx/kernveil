package integration_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/config"
)

type mcpServersJSONFile struct {
	MCPServers map[string]struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	} `json:"mcpServers"`
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate go.mod walking up from cwd")
	return ""
}

func parseShippedClientArgs(t *testing.T, root, relPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(relPath)))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	if strings.HasSuffix(relPath, ".json") {
		var cfg mcpServersJSONFile
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("parse JSON %s: %v", relPath, err)
		}
		if len(cfg.MCPServers) == 0 {
			t.Fatalf("%s has empty mcpServers", relPath)
		}
		for _, srv := range cfg.MCPServers {
			if srv.Command != "kernveil" {
				t.Fatalf("%s server command = %q, want kernveil", relPath, srv.Command)
			}
			return srv.Args
		}
	}
	text := string(raw)
	if !strings.Contains(text, "[mcp_servers.") {
		t.Fatalf("%s missing [mcp_servers.*] header", relPath)
	}
	if !regexp.MustCompile(`(?m)^command\s*=\s*"kernveil"\s*$`).MatchString(text) {
		t.Fatalf("%s missing command = \"kernveil\"", relPath)
	}
	reArgs := regexp.MustCompile(`(?s)args\s*=\s*\[(.*?)\]`)
	m := reArgs.FindStringSubmatch(text)
	if len(m) != 2 {
		t.Fatalf("%s missing args array", relPath)
	}
	var out []string
	reStr := regexp.MustCompile(`"([^"]+)"`)
	for _, sm := range reStr.FindAllStringSubmatch(m[1], -1) {
		out = append(out, sm[1])
	}
	return out
}

// TestMission091_ClientConfigFixturesAndStdioProxy deterministically validates
// every shipped MCP client integration template under examples/clients/ and replays
// its proxy argument topology against real compiled kernveil + mockmcp stdio binaries.
func TestMission091_ClientConfigFixturesAndStdioProxy(t *testing.T) {
	shipped := []string{
		"examples/clients/claude-desktop.json",
		"examples/clients/cursor-mcp.json",
		"examples/clients/gemini-cli.json",
		"examples/clients/antigravity-mcp.json",
		"examples/clients/codex-config.toml",
	}

	root := findRepoRoot(t)
	parsed := make(map[string][]string, len(shipped))
	for _, rel := range shipped {
		args := parseShippedClientArgs(t, root, rel)
		if len(args) < 5 || args[0] != "proxy" {
			t.Fatalf("%s unexpected args: %v", rel, args)
		}
		hasConfig := false
		sepIdx := -1
		for i, a := range args {
			if a == "--config" && i+1 < len(args) {
				hasConfig = true
			}
			if a == "--" {
				sepIdx = i
				break
			}
		}
		if !hasConfig || sepIdx <= 1 || sepIdx+1 >= len(args) {
			t.Fatalf("%s missing --config or upstream command separator '--': %v", rel, args)
		}
		parsed[rel] = args
	}

	goBin := findGoExecutable(t)
	if goBin == "" {
		t.Skip("go compiler binary not present; schema validation completed without subprocess replay")
	}

	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	kvBin := filepath.Join(tmp, "kernveil"+ext)
	mockBin := filepath.Join(tmp, "mockmcp"+ext)

	build := func(target, out string) {
		c := exec.Command(goBin, "build", "-o", out, target)
		c.Dir = root
		c.Env = append(os.Environ(), "GOTOOLCHAIN=local")
		if outB, err := c.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", target, err, string(outB))
		}
	}
	build("./cmd/kernveil", kvBin)
	build("./testdata/mockmcp", mockBin)

	for idx, rel := range shipped {
		rel := rel
		origArgs := parsed[rel]
		t.Run(filepath.Base(rel), func(t *testing.T) {
			caseDir := filepath.Join(tmp, fmt.Sprintf("case-%d", idx))
			if err := os.MkdirAll(caseDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(caseDir, "kernveil.json")
			auditPath := filepath.Join(caseDir, "audit.jsonl")
			trustPath := filepath.Join(caseDir, "trust.json")

			// 1. Initialize default-deny config via CLI, then bind paths + allow only trusted fs_read.
			if out, err := exec.Command(kvBin, "init", "--output", cfgPath).CombinedOutput(); err != nil {
				t.Fatalf("init failed: %v\n%s", err, string(out))
			}
			cfg, err := config.LoadFile(cfgPath)
			if err != nil {
				t.Fatalf("load generated config: %v", err)
			}
			cfg.Audit.Path = auditPath
			cfg.Audit.Mandatory = true
			cfg.Trust.Path = trustPath
			cfg.Trust.Required = true
			cfg.Gateway.ServerID = "client-compat-mcp"
			cfg.Policy.DefaultAction = "DENY"
			cfg.Policy.Rules = []config.RuleConfig{
				{
					ID:           "allow-fs-read",
					Effect:       "ALLOW",
					ServerID:     "client-compat-mcp",
					ToolPattern:  "fs_read",
					Operation:    "tools/call",
					RequireTrust: true,
				},
			}
			cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
				t.Fatal(err)
			}

			// 2. Discover tools non-executing & extract exact fs_read fingerprint.
			listOut, err := exec.Command(kvBin, "tools", "list", "--config", cfgPath, "--json", "--", mockBin).CombinedOutput()
			if err != nil {
				t.Fatalf("tools list failed: %v\n%s", err, string(listOut))
			}
			var disc struct {
				ServerID string `json:"server_id"`
				Tools    []struct {
					Name        string `json:"name"`
					Fingerprint string `json:"fingerprint"`
				} `json:"tools"`
			}
			if err := json.Unmarshal(listOut, &disc); err != nil {
				t.Fatalf("decode tools list: %v\n%s", err, string(listOut))
			}
			var fsReadFP string
			for _, tl := range disc.Tools {
				if tl.Name == "fs_read" {
					fsReadFP = tl.Fingerprint
					break
				}
			}
			if len(fsReadFP) != 64 {
				t.Fatalf("missing fs_read fingerprint in %s", string(listOut))
			}

			// 3. Explicitly enroll fs_read trust binding (leaving shell_exec untrusted/denied).
			if out, err := exec.Command(kvBin, "trust", "enroll", "--config", cfgPath, "--server", disc.ServerID, "--tool", "fs_read", "--fingerprint", fsReadFP, "--json").CombinedOutput(); err != nil {
				t.Fatalf("trust enroll failed: %v\n%s", err, string(out))
			}

			// 4. Mirror shipped client proxy arguments (substituting local config & mockmcp, stripping Linux-only --profile).
			proxyArgs := []string{"proxy"}
			for i := 1; i < len(origArgs); i++ {
				if origArgs[i] == "--" {
					break
				}
				switch origArgs[i] {
				case "--config":
					proxyArgs = append(proxyArgs, "--config", cfgPath)
					i++
				case "--profile":
					i++
				}
			}
			proxyArgs = append(proxyArgs, "--", mockBin)

			cmd := exec.Command(kvBin, proxyArgs...)
			stdinPipe, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdoutPipe, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("start proxy: %v", err)
			}

			sc := bufio.NewScanner(stdoutPipe)
			readResp := func() map[string]any {
				t.Helper()
				if !sc.Scan() {
					t.Fatalf("unexpected EOF reading response (scan err=%v, stderr=%s)", sc.Err(), stderr.String())
				}
				var m map[string]any
				if err := json.Unmarshal(bytes.TrimSpace(sc.Bytes()), &m); err != nil {
					t.Fatalf("bad stdout json %q: %v", sc.Text(), err)
				}
				return m
			}
			send := func(line string) {
				t.Helper()
				if _, err := fmt.Fprintln(stdinPipe, line); err != nil {
					t.Fatalf("write stdin: %v (stderr=%s)", err, stderr.String())
				}
			}

			// Step 1: initialize handshake (wait for id=1 before notifications/initialized)
			send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"fixture-client","version":"1.0"}}}`)
			r1 := readResp()
			if fmt.Sprintf("%v", r1["id"]) != "1" || r1["result"] == nil {
				t.Fatalf("%s initialize failed: %v", rel, r1)
			}

			// Step 2: initialized notification + tools/list
			send(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`)
			send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
			r2 := readResp()
			if fmt.Sprintf("%v", r2["id"]) != "2" || r2["result"] == nil {
				t.Fatalf("%s tools/list failed: %v", rel, r2)
			}

			// Step 3: allowed trusted fs_read (#3) + default-denied shell_exec (#4)
			send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"README.md"}}}`)
			send(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"shell_exec","arguments":{"cmd":"id"}}}`)
			resps := make(map[string]map[string]any, 2)
			for i := 0; i < 2; i++ {
				rm := readResp()
				resps[fmt.Sprintf("%v", rm["id"])] = rm
			}
			_ = stdinPipe.Close()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("proxy exited %v\nstderr=%s", err, stderr.String())
			}

			if _, ok := resps["3"]["result"]; !ok {
				t.Fatalf("%s expected allowed fs_read result for id=3, got %v", rel, resps["3"])
			}
			errObj, ok := resps["4"]["error"].(map[string]any)
			if !ok || fmt.Sprintf("%v", errObj["code"]) != "-32003" {
				t.Fatalf("%s expected -32003 policy denial for shell_exec id=4, got %v", rel, resps["4"])
			}

			// 5. Verify hash-chained audit journal recorded during mediation.
			vOut, err := exec.Command(kvBin, "audit", "verify", "--audit", auditPath, "--json").CombinedOutput()
			if err != nil {
				t.Fatalf("audit verify failed: %v\n%s", err, string(vOut))
			}
			var vr struct {
				Valid bool `json:"valid"`
			}
			if err := json.Unmarshal(vOut, &vr); err != nil || !vr.Valid {
				t.Fatalf("audit verify expected valid=true, got %s (%v)", string(vOut), err)
			}
		})
	}
}
