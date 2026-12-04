package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/config"
)

// TestCLIM08MockMCPHelper acts as a minimal line-delimited MCP server when
// invoked with KERNVEIL_CLI_MOCKMCP=1.
func TestCLIM08MockMCPHelper(t *testing.T) {
	if os.Getenv("KERNVEIL_CLI_MOCKMCP") != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		var resp any
		switch req.Method {
		case "initialize":
			proto, _ := req.Params["protocolVersion"].(string)
			if proto == "" {
				proto = "2025-11-25"
			}
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": proto,
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "mock-m08", "version": "1.0.0"},
				},
			}
		case "notifications/initialized":
			continue
		case "tools/list":
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "ping",
							"description": "Echo test tool",
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
						},
					},
				},
			}
		case "tools/call":
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "pong"}}},
			}
		default:
			if req.ID == nil {
				continue
			}
			resp = map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"error":   map[string]any{"code": -32601, "message": "method not found"},
			}
		}
		b, _ := json.Marshal(resp)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}
	os.Exit(0)
}

func writeCLIConfig(t *testing.T, dir string) string {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.PolicyVersion = "2026-12-04.m08"
	cfg.Audit.Path = filepath.Join(dir, "audit.jsonl")
	cfg.Trust.Path = filepath.Join(dir, "trust.json")
	cfg.Trust.Required = false
	cfg.Execution.WorkingDir = dir
	cfg.Execution.AllowedEnv = []string{"KERNVEIL_CLI_MOCKMCP", "TEMP", "TMP", "SYSTEMROOT", "PATH"}
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "init-allow", Effect: "ALLOW", ServerID: "default", ToolPattern: "*", Operation: "initialize"},
		{ID: "list-allow", Effect: "ALLOW", ServerID: "default", ToolPattern: "*", Operation: "tools/list"},
	}
	cfgPath := filepath.Join(dir, "kernveil.json")
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func TestCLI_Mission08_EndToEndProxyAndToolsWithMockMCP(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := writeCLIConfig(t, dir)
	env := append(os.Environ(), "KERNVEIL_CLI_MOCKMCP=1", "TEMP="+dir, "TMP="+dir)

	// 1. tools list (plain & json) and tools inspect (plain & json) against real mock server.
	for _, argv := range [][]string{
		{"tools", "list", "--config", cfgPath, "--", exe, "-test.run=^TestCLIM08MockMCPHelper$"},
		{"tools", "list", "--config", cfgPath, "--json", "--", exe, "-test.run=^TestCLIM08MockMCPHelper$"},
		{"tools", "inspect", "--config", cfgPath, "--tool", "ping", "--", exe, "-test.run=^TestCLIM08MockMCPHelper$"},
		{"tools", "inspect", "--config", cfgPath, "--tool", "ping", "--json", "--", exe, "-test.run=^TestCLIM08MockMCPHelper$"},
	} {
		var out, errBuf bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		code := cli.Run(ctx, argv, cli.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, Environ: env})
		cancel()
		if code != cli.ExitOK {
			t.Fatalf("%v failed: code=%d out=%s err=%s", argv, code, out.String(), errBuf.String())
		}
	}

	// Missing tool returns ExitRuntimeError cleanly.
	var mOut, mErr bytes.Buffer
	ctxMiss, cancelMiss := context.WithTimeout(context.Background(), 10*time.Second)
	codeMiss := cli.Run(ctxMiss, []string{"tools", "inspect", "--config", cfgPath, "--tool", "nope", "--", exe, "-test.run=^TestCLIM08MockMCPHelper$"}, cli.IO{
		Stdin: strings.NewReader(""), Stdout: &mOut, Stderr: &mErr, Environ: env,
	})
	cancelMiss()
	if codeMiss != cli.ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError for missing tool, got %d", codeMiss)
	}

	// 2. Real interactive proxy MCP session over io.Pipe: initialize -> tools/list -> denied tools/call.
	protoVer := config.DefaultConfig().Gateway.AllowedProtocolVersions[0]
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var pErr bytes.Buffer
	ctxProxy, cancelProxy := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelProxy()

	doneCh := make(chan int, 1)
	go func() {
		doneCh <- cli.Run(ctxProxy, []string{
			"proxy", "--config", cfgPath, "--", exe, "-test.run=^TestCLIM08MockMCPHelper$",
		}, cli.IO{
			Stdin:   inR,
			Stdout:  outW,
			Stderr:  &pErr,
			Environ: env,
		})
		_ = outW.Close()
	}()

	outScan := bufio.NewScanner(outR)
	sendAndRecv := func(line string) string {
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatalf("write stdin %q: %v", line, err)
		}
		if !outScan.Scan() {
			t.Fatalf("expected response for %s (stderr=%s)", line, pErr.String())
		}
		return outScan.Text()
	}

	initResp := sendAndRecv(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + protoVer + `","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`)
	if !strings.Contains(initResp, `"mock-m08"`) {
		t.Fatalf("unexpected initialize response: %s", initResp)
	}
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	listResp := sendAndRecv(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if !strings.Contains(listResp, `"ping"`) {
		t.Fatalf("expected ping in tools/list response: %s", listResp)
	}
	callResp := sendAndRecv(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ping","arguments":{}}}`)
	if !strings.Contains(callResp, `-32003`) {
		t.Fatalf("expected default-deny -32003 for unlisted tools/call: %s", callResp)
	}
	_ = inW.Close()
	codeProxy := <-doneCh
	if codeProxy != cli.ExitOK {
		t.Fatalf("proxy exited %d: err=%s", codeProxy, pErr.String())
	}
}

func TestCLI_Mission08_PackageInspectVerifyAndIdentityPlain(t *testing.T) {
	dir := t.TempDir()
	artBytes := []byte("fake-tgz-archive-bytes-for-cli-test")
	sum512 := sha512.Sum512(artBytes)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])
	artFile := filepath.Join(dir, "demo-1.0.0.tgz")
	if err := os.WriteFile(artFile, artBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	badArtFile := filepath.Join(dir, "tampered.tgz")
	_ = os.WriteFile(badArtFile, []byte("wrong"), 0o600)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/missing-pkg") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		created := "2024-01-01T00:00:00Z"
		doc := map[string]any{
			"name": "demo",
			"dist-tags": map[string]any{
				"latest": "1.0.0",
			},
			"time": map[string]any{
				"created": created,
				"1.0.0":   created,
			},
			"versions": map[string]any{
				"1.0.0": map[string]any{
					"name":    "demo",
					"version": "1.0.0",
					"dist": map[string]any{
						"tarball":   "http://127.0.0.1/demo-1.0.0.tgz",
						"integrity": sri,
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer ts.Close()

	// 1. package inspect plain, json, and 404 ExitPolicyDenied.
	if code, out, errOut := runCLIWithOutput(t, "package", "inspect", "--registry", "npm", "--name", "demo", "--version", "1.0.0", "--registry-url", ts.URL, "--allow-insecure-registry"); code != cli.ExitOK || !strings.Contains(out, "Package: npm:demo") {
		t.Fatalf("package inspect plain failed: code=%d out=%s err=%s", code, out, errOut)
	}
	if code, _, _ := runCLIWithOutput(t, "package", "inspect", "--registry", "npm", "--name", "missing-pkg", "--registry-url", ts.URL, "--allow-insecure-registry", "--json"); code != cli.ExitPolicyDenied {
		t.Fatalf("expected ExitPolicyDenied for 404 package inspect, got %d", code)
	}

	// 2. package explain plain with verified local artifact -> ExitOK with default policy, and tampered artifact -> ExitIntegrityFailed.
	storeDir := filepath.Join(dir, "art-store")
	auditPath := filepath.Join(dir, "supply-audit.jsonl")
	codeExp, expOut, expErr := runCLIWithOutput(t, "package", "explain", "--registry", "npm", "--name", "demo", "--version", "1.0.0", "--registry-url", ts.URL, "--allow-insecure-registry", "--artifact", artFile, "--store", storeDir, "--audit", auditPath)
	if codeExp != cli.ExitOK || !strings.Contains(expOut, "VerifiedArtifacts: 1/1") {
		t.Fatalf("package explain unexpected result: code=%d out=%s err=%s", codeExp, expOut, expErr)
	}
	if codeTamper, _, _ := runCLIWithOutput(t, "package", "verify", "--registry", "npm", "--name", "demo", "--version", "1.0.0", "--registry-url", ts.URL, "--allow-insecure-registry", "--artifact", badArtFile); codeTamper != cli.ExitIntegrityFailed {
		t.Fatalf("expected ExitIntegrityFailed on tampered artifact, got %d", codeTamper)
	}

	// 3. identity register-key --pub-file, rotate, revoke plain outputs.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(dir, "ext.pub")
	_ = os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600)
	idDir := filepath.Join(dir, "id")
	appDir := filepath.Join(dir, "app")
	if code, _, errOut := runCLIWithOutput(t, "identity", "register-key", "--identity-dir", idDir, "--issuer", "ext-ci", "--pub-file", pubFile, "--purpose", "capability"); code != cli.ExitOK {
		t.Fatalf("identity register-key plain failed: %d (%s)", code, errOut)
	}
	if code, _, _ := runCLIWithOutput(t, "identity", "init", "--identity-dir", idDir, "--issuer", "local-op"); code != cli.ExitOK {
		t.Fatalf("identity init plain failed: %d", code)
	}
	codeRot, rotOut, _ := runCLIWithOutput(t, "identity", "rotate", "--identity-dir", idDir, "--issuer", "local-op", "--revoke-previous")
	if codeRot != cli.ExitOK || !strings.Contains(rotOut, "Rotated issuer=local-op") {
		t.Fatalf("identity rotate plain failed: %d (%s)", codeRot, rotOut)
	}
	if code, _, _ := runCLIWithOutput(t, "identity", "inspect", "--identity-dir", idDir); code != cli.ExitOK {
		t.Fatalf("identity inspect list plain failed: %d", code)
	}
	// Verify registered key appeared and extract first key_id to test revoke.
	_, listJSON, _ := runCLIWithOutput(t, "identity", "inspect", "--identity-dir", idDir, "--json")
	var keyList struct {
		Keys []struct {
			KeyID string `json:"key_id"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(listJSON), &keyList); err == nil && len(keyList.Keys) > 0 {
		if code, _, _ := runCLIWithOutput(t, "identity", "revoke", "--identity-dir", idDir, "--approval-dir", appDir, "--key-id", keyList.Keys[0].KeyID, "--reason", "test-rev"); code != cli.ExitOK {
			t.Fatalf("identity revoke failed: %d", code)
		}
	}
	_ = hex.EncodeToString
}
