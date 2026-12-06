package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/approval"
	"github.com/aaryx/kernveil/internal/cli"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/keyring"
	"github.com/aaryx/kernveil/internal/supplypolicy"
)

func TestM081SubprocessHelper(t *testing.T) {
	if os.Getenv("KERNVEIL_M081_HELPER_ROLE") != "mcp-server" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		var res any
		switch req.Method {
		case "initialize":
			res = map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake-mcp", "version": "1.0.0"},
			}
		case "tools/list":
			res = map[string]any{
				"tools": []map[string]any{{
					"name":        "safe_echo",
					"description": "echoes input",
					"inputSchema": map[string]any{"type": "object"},
				}},
			}
		case "notifications/initialized":
			continue
		default:
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"},
			})
			_, _ = os.Stdout.Write(append(resp, '\n'))
			continue
		}
		resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		_, _ = os.Stdout.Write(append(resp, '\n'))
	}
	os.Exit(0)
}

func TestCLI_M081_InstallApplyToolsTextAndProxyAuth(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	proj := filepath.Join(tmp, "proj")
	_ = os.MkdirAll(proj, 0o755)
	artStore := filepath.Join(tmp, "store")
	auditPath := filepath.Join(tmp, "audit.jsonl")
	idDir := filepath.Join(tmp, "identity")
	appDir := filepath.Join(tmp, "approvals")

	// Prepare keyring + verified plan with one npm tarball in artifact store.
	mustCLI(t, cli.ExitOK, "identity", "init", "--identity-dir", idDir, "--issuer", "local-operator")

	pkgBytes := []byte("tgz-payload-m081")
	sum512 := sha512.Sum512(pkgBytes)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])
	pkgFile := filepath.Join(tmp, "widget-1.0.0.tgz")
	_ = os.WriteFile(pkgFile, pkgBytes, 0o600)
	mustCLI(t, cli.ExitOK, "artifact", "store", "--file", pkgFile, "--sri", sri, "--store", artStore)

	lockFile := filepath.Join(proj, "package-lock.json")
	_ = os.WriteFile(lockFile, []byte(`{
		"name": "app", "version": "1.0.0", "lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0", "dependencies": {"widget": "1.0.0"}},
			"node_modules/widget": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/widget/-/widget-1.0.0.tgz", "integrity": "`+sri+`"}
		}
	}`), 0o600)

	polPath := filepath.Join(tmp, "pol.json")
	pol := supplypolicy.DefaultPolicy()
	polBytes, _ := json.Marshal(pol)
	_ = os.WriteFile(polPath, polBytes, 0o600)

	planPath := filepath.Join(tmp, "plan.json")
	mustCLI(t, cli.ExitOK, "install", "plan", "--ecosystem", "npm", "--lockfile", lockFile, "--target-dir", proj, "--output", planPath, "--policy", polPath, "--store", artStore)

	// 1. Install apply approval & failure-path matrix.
	// 1a. Unapproved --require-approval queues request and denies before dispatch (JSON & text).
	code, _, errOut := execCLI(t, "", "install", "apply", "--plan", planPath, "--policy", polPath, "--store", artStore, "--audit", auditPath,
		"--identity-dir", idDir, "--approval-dir", appDir, "--require-approval", "--principal", "agent-inst", "--confirm", "--json")
	if code != cli.ExitPolicyDenied {
		t.Fatalf("expected ExitPolicyDenied for unapproved install apply, got %d (stderr=%s)", code, errOut)
	}
	_, listOut, _ := execCLI(t, "", "approval", "list", "--approval-dir", appDir, "--status", approval.StatusPending)
	reqID := reKVA.FindString(listOut)
	if reqID == "" {
		t.Fatalf("expected queued approval request after denied install apply, got %q", listOut)
	}
	mustCLI(t, cli.ExitOK, "approval", "approve", "--identity-dir", idDir, "--approval-dir", appDir, "--id", reqID, "--approver", "human-reviewer", "--audience", "kernveil-installer")

	// 1b. Approved apply against missing installer executable consumes single-use token and exits ExitRuntimeError.
	code, out, errOut := execCLI(t, "", "install", "apply", "--plan", planPath, "--policy", polPath, "--store", artStore, "--audit", auditPath,
		"--identity-dir", idDir, "--approval-dir", appDir, "--approval-id", reqID, "--principal", "agent-inst",
		"--installer", filepath.Join(tmp, "nonexistent-npm"), "--confirm")
	if code != cli.ExitRuntimeError || !strings.Contains(out, "Authorized: true") || !strings.Contains(out, "Installed: false") || !strings.Contains(out, "INSTALL_UNKNOWN") {
		t.Fatalf("expected authorized non-installed error for nonexistent installer, code=%d out=%q err=%q", code, out, errOut)
	}

	// 1c. Invalid store or unsupported --profile path fail closed.
	mustCLI(t, cli.ExitRuntimeError, "install", "apply", "--plan", planPath, "--policy", polPath, "--store", lockFile, "--audit", auditPath, "--confirm")
	if runtime.GOOS != "linux" {
		profFile := filepath.Join(tmp, "prof.json")
		_ = os.WriteFile(profFile, []byte(`{}`), 0o600)
		mustCLI(t, cli.ExitUsageOrConfig, "install", "apply", "--plan", planPath, "--policy", polPath, "--store", artStore, "--audit", auditPath, "--profile", profFile, "--confirm")
	}

	// 2. Tools list & inspect text mode + corrupt trust store warning + missing tool error.
	cfg := config.DefaultConfig()
	cfg.Audit.Path = auditPath
	cfg.Trust.Path = filepath.Join(tmp, "trust.json")
	cfg.Execution.AllowedEnv = append(cfg.Execution.AllowedEnv, "KERNVEIL_M081_HELPER_ROLE")
	cfg.Policy.Rules = []config.RuleConfig{{
		ID: "allow-echo", Effect: config.ActionRequireApproval, ServerID: cfg.Gateway.ServerID, Operation: "tools/call", ToolPattern: "safe_echo",
	}}
	cfgBytes, _ := json.MarshalIndent(cfg, "", "  ")
	cfgPath := filepath.Join(tmp, "kernveil.json")
	_ = os.WriteFile(cfgPath, cfgBytes, 0o600)

	runMCP := func(args ...string) (int, string, string) {
		var oBuf, eBuf bytes.Buffer
		c := cli.Run(context.Background(), args, cli.IO{
			Stdin: strings.NewReader(""), Stdout: &oBuf, Stderr: &eBuf,
			Environ: append(os.Environ(), "KERNVEIL_M081_HELPER_ROLE=mcp-server"),
		})
		return c, oBuf.String(), eBuf.String()
	}
	c, out, errOut := runMCP("tools", "list", "--config", cfgPath, "--", exe, "-test.run=^TestM081SubprocessHelper$")
	if c != cli.ExitOK || !strings.Contains(out, "safe_echo") {
		t.Fatalf("tools list text failed: code=%d out=%q err=%q", c, out, errOut)
	}
	c, out, errOut = runMCP("tools", "inspect", "--config", cfgPath, "--tool", "safe_echo", "--", exe, "-test.run=^TestM081SubprocessHelper$")
	if c != cli.ExitOK || !strings.Contains(out, "Fingerprint:") {
		t.Fatalf("tools inspect text failed: code=%d out=%q err=%q", c, out, errOut)
	}
	c, _, _ = runMCP("tools", "inspect", "--config", cfgPath, "--tool", "not_present", "--", exe, "-test.run=^TestM081SubprocessHelper$")
	if c != cli.ExitRuntimeError {
		t.Fatalf("expected ExitRuntimeError for missing tool, got %d", c)
	}
	// Corrupt trust store prints warning in tools list & inspect without trusting tools.
	_ = os.WriteFile(cfg.Trust.Path, []byte("{corrupt"), 0o600)
	c, out, errOut = runMCP("tools", "list", "--config", cfgPath, "--", exe, "-test.run=^TestM081SubprocessHelper$")
	if c != cli.ExitOK || !strings.Contains(out, "UNAVAILABLE") || !strings.Contains(errOut, "trust store unavailable") {
		t.Fatalf("expected UNAVAILABLE warning for corrupt trust store, code=%d out=%q err=%q", c, out, errOut)
	}

	// 3. Proxy with cryptographic session & REQUIRE_APPROVAL auth wiring (synchronous pipe).
	kr, _ := keyring.Open(idDir)
	ss, _ := identity.OpenSessionStore(filepath.Join(idDir, "sessions"))
	sessRec, err := ss.CreateSession(identity.SessionIdentity{
		Principal: "mcp-agent", Issuer: "local-operator", Mode: config.ModeGateway,
		Domain: identity.DomainMCP, PolicyDigest: "sha256:pol-proxy",
	}, 10*time.Minute, kr, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var pErr bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- cli.Run(context.Background(), []string{
			"proxy", "--config", cfgPath, "--identity-dir", idDir, "--approval-dir", appDir,
			"--session-id", sessRec.SessionID, "--principal", "mcp-agent",
			"--", exe, "-test.run=^TestM081SubprocessHelper$",
		}, cli.IO{
			Stdin: inR, Stdout: outW, Stderr: &pErr,
			Environ: append(os.Environ(), "KERNVEIL_M081_HELPER_ROLE=mcp-server"),
		})
		_ = outW.Close()
	}()
	outSc := bufio.NewScanner(outR)
	sendAndRecv := func(line string) string {
		_, _ = io.WriteString(inW, line+"\n")
		if !outSc.Scan() {
			t.Fatalf("proxy closed stdout prematurely: err=%v stderr=%s", outSc.Err(), pErr.String())
		}
		return outSc.Text()
	}
	initResp := sendAndRecv(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + cfg.Gateway.AllowedProtocolVersions[0] + `","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if !strings.Contains(initResp, `"serverInfo"`) {
		t.Fatalf("unexpected initialize response: %s", initResp)
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	listResp := sendAndRecv(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if !strings.Contains(listResp, `"safe_echo"`) {
		t.Fatalf("unexpected tools/list response: %s", listResp)
	}
	callResp := sendAndRecv(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_echo","arguments":{"x":"1"}}}`)
	if !strings.Contains(callResp, `-32003`) {
		t.Fatalf("expected default-deny / approval denial -32003, got: %s", callResp)
	}
	_ = inW.Close()
	if pCode := <-doneCh; pCode != cli.ExitOK {
		t.Fatalf("proxy auth session failed: code=%d stderr=%s", pCode, pErr.String())
	}

	// 4. package verify/check error classification via synthetic HTTP server (redirect/bad-JSON/500/invalid-name).
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "redirect"):
			http.Redirect(w, r, "https://other-host.example/foo", http.StatusFound)
		case strings.Contains(r.URL.Path, "badjson"):
			_, _ = io.WriteString(w, "{not-json")
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer ts.Close()
	for _, pkgName := range []string{"redirect-pkg", "badjson-pkg", "err500-pkg"} {
		code, _, _ := execCLI(t, "", "package", "verify", "--registry", "npm", "--name", pkgName, "--version", "1.0.0", "--registry-url", ts.URL, "--allow-insecure-registry", "--config", cfgPath)
		if code != cli.ExitPolicyDenied {
			t.Errorf("package verify %s: expected ExitPolicyDenied, got %d", pkgName, code)
		}
	}
	mustCLI(t, cli.ExitUsageOrConfig, "package", "verify", "--registry", "npm", "--name", "INVALID SPACE", "--registry-url", ts.URL, "--allow-insecure-registry")
	_ = regexp.MustCompile
}
