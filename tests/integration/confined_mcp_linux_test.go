//go:build linux && amd64

package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/gateway"
	"github.com/kernveil/kernveil/internal/policy"
	"github.com/kernveil/kernveil/internal/runtimeexec"
	"github.com/kernveil/kernveil/internal/sandbox"
)

func TestConfinedMCPGateway_EndToEnd(t *testing.T) {
	caps := sandbox.DetectCapabilities()
	if !caps.Supported() {
		t.Skipf("CONFINED mode unsupported on this host: %s", strings.Join(caps.Missing, ", "))
	}

	// Optional prebuilt binary path injected when running inside minimal runtime environment without Go compiler.
	mcpBin := os.Getenv("KERNVEIL_CONFINEDMCP_BIN")
	if mcpBin == "" {
		t.Skip("KERNVEIL_CONFINEDMCP_BIN not set; set to prebuilt testdata/confinedmcp binary to run full confined MCP gateway integration")
	}
	mcpResolved, err := filepath.EvalSymlinks(mcpBin)
	if err != nil {
		t.Fatalf("resolve confinedmcp binary: %v", err)
	}

	base := t.TempDir()
	_ = os.Chmod(base, 0o777)
	if parent := filepath.Dir(base); parent != base {
		_ = os.Chmod(parent, 0o777)
	}
	ws := filepath.Join(base, "ws")
	outDir := filepath.Join(ws, "out")
	_ = os.MkdirAll(outDir, 0o777)
	_ = os.Chmod(ws, 0o777)
	_ = os.Chmod(outDir, 0o777)

	allowedFile := filepath.Join(ws, "readme.txt")
	sentinelFile := filepath.Join(base, "sentinel.txt")
	if err := os.WriteFile(allowedFile, []byte("SAFE_WS_DATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinelFile, []byte("SYNTHETIC_HOST_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Host TCP listener that must remain unreachable from inside confined upstream MCP server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var hostAccepted sync.WaitGroup
	dialedHost := false
	hostAccepted.Add(1)
	go func() {
		defer hostAccepted.Done()
		c, err := ln.Accept()
		if err == nil {
			dialedHost = true
			_ = c.Close()
		}
	}()

	auditPath := filepath.Join(base, "audit", "audit.jsonl")
	stateDir := filepath.Join(base, "state")

	execRoots := []string{filepath.Dir(mcpResolved)}
	readRoots := []string{ws, filepath.Dir(mcpResolved)}
	for _, sys := range []string{"/bin", "/usr", "/lib", "/lib64"} {
		if info, serr := os.Stat(sys); serr == nil && info.IsDir() {
			readRoots = append(readRoots, sys)
		}
	}

	prof := sandbox.Profile{
		SchemaVersion:      sandbox.ProfileSchemaVersion,
		Name:               "confined-mcp-test",
		Mode:               sandbox.ModeConfined,
		WorkDir:            ws,
		ReadRoots:          readRoots,
		WriteRoots:         []string{outDir},
		ReadFiles:          []string{"/dev/null", "/dev/urandom", "/dev/zero"},
		WriteFiles:         []string{"/dev/null"},
		ExecRoots:          execRoots,
		AllowedExecutables: []string{mcpResolved},
		EnvAllowlist:       []string{"PATH", "LANG"},
		EnvFixed:           map[string]string{"PATH": "/bin:/usr/bin", "HOME": ws},
		Network:            sandbox.NetworkDisabled,
		TimeoutSeconds:     30,
		Limits:             sandbox.Limits{MaxProcesses: 64, MaxOpenFiles: 256, MaxFileSizeMB: 4},
		RequiredControls:   sandbox.MandatoryControls(),
	}
	hc := sandbox.ResolveHostContext(auditPath, stateDir, nil, nil, nil, nil)
	if err := sandbox.ValidateHostContext(prof, hc); err != nil {
		t.Fatalf("ValidateHostContext failed: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Audit.Path = auditPath
	cfg.Gateway.ServerID = "confined-mcp"
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "allow-read", Effect: config.ActionAllow, ServerID: "confined-mcp", ToolPattern: "probe_read", Operation: "tools/call"},
		{ID: "allow-write", Effect: config.ActionAllow, ServerID: "confined-mcp", ToolPattern: "probe_write", Operation: "tools/call"},
		{ID: "allow-dial", Effect: config.ActionAllow, ServerID: "confined-mcp", ToolPattern: "probe_dial", Operation: "tools/call"},
	}

	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := audit.OpenJournal(auditPath, cfg.Audit.RedactKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	proc, err := runtimeexec.Start(ctx, runtimeexec.Spec{
		Mode:          runtimeexec.ModeConfined,
		Command:       mcpBin,
		WorkingDir:    ws,
		HostEnviron:   os.Environ(),
		ShutdownGrace: 2 * time.Second,
		Profile:       &prof,
		AuditPath:     auditPath,
		AuditJournal:  journal,
		StateDir:      stateDir,
		HostContext:   &hc,
	})
	if err != nil {
		t.Fatalf("start confined MCP upstream failed: %v", err)
	}
	if !proc.Confined() {
		t.Fatal("expected proc.Confined()==true")
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	var diag bytes.Buffer

	gw, err := gateway.New(cfg, engine, journal, clientInR, clientOutW, &diag, &gateway.PipeEndpoint{
		In:      proc.Stdin(),
		Out:     proc.Stdout(),
		CloseFn: proc.Shutdown,
	})
	if err != nil {
		t.Fatal(err)
	}

	gwErrCh := make(chan error, 1)
	go func() {
		gwErrCh <- gw.Run(ctx)
		_ = clientOutW.Close()
	}()

	replies := make(chan map[string]any, 16)
	go func() {
		defer close(replies)
		sc := bufio.NewScanner(clientOutR)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Errorf("non-JSON line leaked to MCP stdout: %q (%v)", sc.Text(), err)
				return
			}
			replies <- m
		}
	}()

	call := func(line string) map[string]any {
		_, _ = io.WriteString(clientInW, line+"\n")
		select {
		case r, ok := <-replies:
			if !ok {
				t.Fatalf("stdout closed during %s (diag=%s stderr=%s)", line, diag.String(), proc.RecentStderr())
			}
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for reply to %s", line)
			return nil
		}
	}

	// 1. Handshake & tools/list
	rInit := call(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`)
	if rInit["error"] != nil {
		t.Fatalf("initialize error: %v", rInit)
	}
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	rList := call(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if rList["error"] != nil {
		t.Fatalf("tools/list error: %v", rList)
	}

	// 2. Allowed MCP call inside granted workspace root succeeds.
	rReadOK := call(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"probe_read","arguments":{"path":"` + allowedFile + `"}}}`)
	if b, _ := json.Marshal(rReadOK); !strings.Contains(string(b), "SAFE_WS_DATA") {
		t.Fatalf("allowed workspace read failed inside sandbox: %s", b)
	}

	// 3. Allowed MCP call attempting to escape to sentinel outside read_roots is blocked by Landlock.
	rReadDeny := call(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"probe_read","arguments":{"path":"` + sentinelFile + `"}}}`)
	if b, _ := json.Marshal(rReadDeny); strings.Contains(string(b), "SYNTHETIC_HOST_SECRET") || !strings.Contains(string(b), "permission denied") {
		t.Fatalf("kernel failed to block sentinel read from allowed MCP tool: %s", b)
	}

	// 4. Allowed MCP call attempting to read audit journal is blocked by Landlock.
	rAuditDeny := call(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"probe_read","arguments":{"path":"` + auditPath + `"}}}`)
	if b, _ := json.Marshal(rAuditDeny); !strings.Contains(string(b), "permission denied") {
		t.Fatalf("kernel failed to block audit journal read from MCP server: %s", b)
	}

	// 5. Allowed write inside WriteRoots works; outside WriteRoots (ws) denied by Landlock.
	rWriteOK := call(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"probe_write","arguments":{"path":"` + filepath.Join(outDir, "ok.txt") + `","data":"hello"}}}`)
	if b, _ := json.Marshal(rWriteOK); !strings.Contains(string(b), "WROTE:") {
		t.Fatalf("allowed write inside write_roots failed: %s", b)
	}
	rWriteDeny := call(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"probe_write","arguments":{"path":"` + filepath.Join(ws, "escape.txt") + `","data":"bad"}}}`)
	if b, _ := json.Marshal(rWriteDeny); !strings.Contains(string(b), "permission denied") {
		t.Fatalf("kernel failed to deny write outside write_roots: %s", b)
	}

	// 6. Allowed MCP call attempting TCP loopback dial is blocked by CLONE_NEWNET.
	rDial := call(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"probe_dial","arguments":{"addr":"` + ln.Addr().String() + `"}}}`)
	if b, _ := json.Marshal(rDial); !strings.Contains(string(b), `"isError":true`) {
		t.Fatalf("network isolation failed to reject host loopback dial: %s", b)
	}

	// 7. Policy-denied tool is blocked by gateway (-32003) independent of OS permissions.
	rShellDeny := call(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shell_exec","arguments":{"cmd":"id"}}}`)
	errObj, _ := rShellDeny["error"].(map[string]any)
	if errObj == nil || int(errObj["code"].(float64)) != -32003 {
		t.Fatalf("expected MCP policy denial -32003, got: %v", rShellDeny)
	}

	// Clean EOF teardown.
	_ = clientInW.Close()
	if gerr := <-gwErrCh; gerr != nil {
		t.Fatalf("gateway returned error: %v", gerr)
	}
	_ = ln.Close()
	hostAccepted.Wait()
	if dialedHost {
		t.Fatal("confined MCP upstream connected to host loopback socket!")
	}

	sr := proc.SandboxResult()
	if !sr.Confined || sr.Leftover != 0 || !sr.CleanupOK {
		t.Fatalf("unexpected sandbox session result: %+v", sr)
	}
	_ = journal.Close()
	vr, err := audit.VerifyFile(auditPath)
	if err != nil || !vr.Valid || vr.RecordCount < 6 {
		t.Fatalf("audit verification failed after confined MCP run: vr=%+v err=%v", vr, err)
	}
}
