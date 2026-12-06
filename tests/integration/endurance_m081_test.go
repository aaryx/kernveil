package integration_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/audit"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/gateway"
	"github.com/aaryx/kernveil/internal/policy"
	"github.com/aaryx/kernveil/internal/protocol"
	"github.com/aaryx/kernveil/internal/provenance"
	"github.com/aaryx/kernveil/internal/tooltrust"
)

func percentileDur(sorted []time.Duration, p int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted) - 1) * p / 100
	return sorted[idx]
}

// TestM081_LongDurationEndurance executes long-running throughput, memory-stability, goroutine-leak,
// and audit-integrity workloads when KERNVEIL_LONG_ENDURANCE=1 is set.
func TestM081_LongDurationEndurance(t *testing.T) {
	if os.Getenv("KERNVEIL_LONG_ENDURANCE") != "1" {
		t.Skip("set KERNVEIL_LONG_ENDURANCE=1 to execute Mission 08.1 long-duration endurance suite")
	}

	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	gBefore := runtime.NumGoroutine()

	// 1. 1,000,000 Policy Evaluations.
	cfg := gatewayTestConfig(filepath.Join(t.TempDir(), "unused.jsonl"))
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	actAllow := policy.ActionContext{
		SessionID:  "kvs-endure",
		ServerID:   "synth",
		ToolName:   "fs_read",
		Operation:  "tools/call",
		TrustState: string(tooltrust.StateTrusted),
		Args:       map[string]any{"path": "./workspace/main.go"},
	}
	actDeny := policy.ActionContext{
		SessionID:  "kvs-endure",
		ServerID:   "synth",
		ToolName:   "fs_read",
		Operation:  "tools/call",
		TrustState: string(tooltrust.StateTrusted),
		Args:       map[string]any{"path": "./workspace/.env"},
	}
	const nPolicy = 1_000_000
	tPol := time.Now()
	for i := 0; i < nPolicy; i++ {
		if i%10 == 0 {
			if d := engine.Evaluate(actDeny); d.Allowed {
				t.Fatalf("deny bypassed at iter %d", i)
			}
		} else {
			if d := engine.Evaluate(actAllow); !d.Allowed {
				t.Fatalf("allow denied at iter %d: %+v", i, d)
			}
		}
	}
	polElapsed := time.Since(tPol)
	t.Logf("ENDURANCE_POLICY n=%d elapsed=%s ops_per_sec=%.0f", nPolicy, polElapsed.Round(time.Millisecond), float64(nPolicy)/polElapsed.Seconds())

	// 2. 100,000 Hash-Chained Audit Journal Appends + Full Verification + Storage Growth Measurement.
	auditEndurePath := filepath.Join(t.TempDir(), "audit-100k.jsonl")
	j100k, err := audit.OpenJournal(auditEndurePath, cfg.Audit.RedactKeys)
	if err != nil {
		t.Fatal(err)
	}
	const nAudit = 100_000
	tAud := time.Now()
	for i := 0; i < nAudit; i++ {
		if _, err := j100k.Append(context.Background(), audit.EventInput{
			SessionID:      "kvs-audit-100k",
			RequestID:      fmt.Sprintf("req-%d", i),
			ActionCategory: "mcp_tool_call",
			ServerID:       "synth",
			TargetIdentity: "synth/fs_read",
			PolicyVersion:  cfg.PolicyVersion,
			Decision:       config.ActionAllow,
			ReasonCode:     policy.ReasonExplicitAllow,
			Outcome:        audit.OutcomeAuthorizedPreDispatch,
			Mode:           cfg.Mode,
			Metadata:       map[string]any{"token": "secret-should-redact", "seq": i},
		}); err != nil {
			t.Fatalf("audit append %d failed: %v", i, err)
		}
	}
	audAppendElapsed := time.Since(tAud)
	_ = j100k.Close()

	tVer := time.Now()
	vr, err := audit.VerifyFile(auditEndurePath)
	verElapsed := time.Since(tVer)
	if err != nil || !vr.Valid || vr.RecordCount != nAudit {
		t.Fatalf("VerifyFile 100k failed: vr=%+v err=%v", vr, err)
	}
	st, statErr := os.Stat(auditEndurePath)
	if statErr != nil {
		t.Fatal(statErr)
	}
	t.Logf("ENDURANCE_AUDIT_100K n=%d append=%s verify=%s bytes=%d bytes_per_record=%d",
		nAudit, audAppendElapsed.Round(time.Millisecond), verElapsed.Round(time.Millisecond), st.Size(), st.Size()/int64(nAudit))

	// 3. 10,000 Mediated MCP Operations End-to-End through Gateway.
	gwAuditPath := filepath.Join(t.TempDir(), "gw-10k-audit.jsonl")
	gwCfg := gatewayTestConfig(gwAuditPath)
	gwEngine, err := policy.NewEngine(gwCfg)
	if err != nil {
		t.Fatal(err)
	}
	gwJournal, err := audit.OpenJournal(gwAuditPath, gwCfg.Audit.RedactKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gwJournal.Close() }()

	c2gR, c2gW := io.Pipe()
	g2cR, g2cW := io.Pipe()
	g2uR, g2uW := io.Pipe()
	u2gR, u2gW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &syntheticMCPServer{t: t, in: g2uR, out: u2gW}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		srv.run(ctx)
	}()

	gw, err := gateway.New(gwCfg, gwEngine, gwJournal, c2gR, g2cW, io.Discard, &gateway.PipeEndpoint{In: g2uW, Out: u2gR})
	if err != nil {
		t.Fatal(err)
	}
	gwDone := make(chan struct{})
	go func() {
		defer close(gwDone)
		_ = gw.Run(ctx)
		_ = g2cW.Close()
	}()

	reader := bufio.NewReader(g2cR)
	roundtrip := func(line string) []byte {
		if _, err := io.WriteString(c2gW, line+"\n"); err != nil {
			t.Fatalf("write to gateway: %v", err)
		}
		resp, err := protocol.ReadLineBounded(reader, 1<<20)
		if err != nil {
			t.Fatalf("read from gateway: %v", err)
		}
		return resp
	}
	roundtrip(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{},"clientInfo":{"name":"endure","version":"1"}}}`)
	_, _ = io.WriteString(c2gW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")

	const nMCP = 10_000
	mcpLats := make([]time.Duration, 0, nMCP)
	tMCP := time.Now()
	for i := 0; i < nMCP; i++ {
		id := i + 10
		line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"./workspace/main.go"}}}`, id)
		if i%50 == 0 {
			line = fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"./workspace/.env"}}}`, id)
		}
		t0 := time.Now()
		_ = roundtrip(line)
		mcpLats = append(mcpLats, time.Since(t0))
	}
	mcpElapsed := time.Since(tMCP)
	_ = c2gW.Close()
	cancel()
	<-gwDone
	<-srvDone
	_ = gwJournal.Close()

	vrGW, err := audit.VerifyFile(gwAuditPath)
	if err != nil || !vrGW.Valid || vrGW.RecordCount < nMCP {
		t.Fatalf("gateway 10k audit verification failed: vr=%+v err=%v", vrGW, err)
	}
	gwStat, _ := os.Stat(gwAuditPath)
	sort.Slice(mcpLats, func(i, j int) bool { return mcpLats[i] < mcpLats[j] })
	t.Logf("ENDURANCE_MCP_10K n=%d elapsed=%s ops_per_sec=%.0f p50=%s p95=%s p99=%s max=%s audit_records=%d audit_bytes=%d",
		nMCP, mcpElapsed.Round(time.Millisecond), float64(nMCP)/mcpElapsed.Seconds(),
		percentileDur(mcpLats, 50), percentileDur(mcpLats, 95), percentileDur(mcpLats, 99), mcpLats[len(mcpLats)-1],
		vrGW.RecordCount, gwStat.Size())

	// 4. 200 Rooted Sigstore Verification Cycles (Offline Fulcio + Rekor + TUF RootStore).
	provFixtures := filepath.Join("..", "..", "internal", "provenance", "testdata")
	trBytes, err := os.ReadFile(filepath.Join(provFixtures, "sigstore_public_good_trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	sumsBytes, err := os.ReadFile(filepath.Join(provFixtures, "v0.7.0-rc.1_SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	bundleBytes, err := os.ReadFile(filepath.Join(provFixtures, "v0.7.0-rc.1_SHA256SUMS.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	sumArr := sha256.Sum256(sumsBytes)
	trNow := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	trStore, err := provenance.OpenTrustRootStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trStore.InitRoot("pg", "pg-v1", trBytes, trNow.Add(30*24*time.Hour), trNow, "endure"); err != nil {
		t.Fatal(err)
	}
	sigProv := &provenance.SigstoreProvider{RootStore: trStore, Now: func() time.Time { return trNow }}
	expSig := provenance.Expected{
		Digests:                []artifact.Digest{{Algorithm: "sha256", Hex: hex.EncodeToString(sumArr[:])}},
		AllowedOIDCIssuers:     []string{"https://token.actions.githubusercontent.com"},
		AllowedCertificateSANs: []string{"https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.7.0-rc.1"},
	}
	const nSig = 200
	sigLats := make([]time.Duration, 0, nSig)
	tSig := time.Now()
	for i := 0; i < nSig; i++ {
		t0 := time.Now()
		r, verr := sigProv.Verify(context.Background(), bundleBytes, expSig)
		if verr != nil || !r.Verified {
			t.Fatalf("sigstore verify iter %d failed: %+v err=%v", i, r, verr)
		}
		sigLats = append(sigLats, time.Since(t0))
	}
	sigElapsed := time.Since(tSig)
	sort.Slice(sigLats, func(i, j int) bool { return sigLats[i] < sigLats[j] })
	t.Logf("ENDURANCE_SIGSTORE_200 n=%d elapsed=%s ops_per_sec=%.1f p50=%s p95=%s p99=%s max=%s",
		nSig, sigElapsed.Round(time.Millisecond), float64(nSig)/sigElapsed.Seconds(),
		percentileDur(sigLats, 50), percentileDur(sigLats, 95), percentileDur(sigLats, 99), sigLats[len(sigLats)-1])

	// Check goroutine leak + post-GC heap stability.
	time.Sleep(25 * time.Millisecond)
	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	gAfter := runtime.NumGoroutine()
	t.Logf("ENDURANCE_RESOURCES goroutines_before=%d goroutines_after=%d heap_alloc_before_kb=%d heap_alloc_after_kb=%d heap_inuse_after_kb=%d num_gc=%d",
		gBefore, gAfter, mBefore.HeapAlloc/1024, mAfter.HeapAlloc/1024, mAfter.HeapInuse/1024, mAfter.NumGC-mBefore.NumGC)
	if gAfter > gBefore+2 {
		t.Fatalf("potential goroutine leak: before=%d after=%d", gBefore, gAfter)
	}
}
