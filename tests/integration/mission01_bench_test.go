package integration_test

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/catalog"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/fingerprint"
	"github.com/kernveil/kernveil/internal/policy"
	"github.com/kernveil/kernveil/internal/protocol"
	"github.com/kernveil/kernveil/internal/schema"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

var benchSchema = json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","maxLength":256},"depth":{"type":"integer","minimum":1,"maximum":8}},"required":["path"],"additionalProperties":false}`)

func BenchmarkParseMessage(b *testing.B) {
	line := []byte(`{"jsonrpc":"2.0","id":"7","method":"tools/call","params":{"name":"read","arguments":{"path":"a"}}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := protocol.ParseMessage(line, 1<<20, 32); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFingerprintCompute(b *testing.B) {
	def := fingerprint.Definition{ServerID: "bench", Name: "read", Description: "read a file", InputSchema: benchSchema}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := fingerprint.Compute(def); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSchemaValidate(b *testing.B) {
	v, err := schema.Compile(benchSchema)
	if err != nil {
		b.Fatal(err)
	}
	args := json.RawMessage(`{"path":"workspace/main.go","depth":2}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.ValidateRaw(args); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPolicyEvaluate(b *testing.B) {
	cfg := config.DefaultConfig()
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "allow", Effect: config.ActionAllow, ServerID: "bench", ToolPattern: "read", Operation: "tools/call", RequireTrust: true},
		{ID: "deny", Effect: config.ActionDeny, ServerID: "bench", ToolPattern: "read", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{Contains: map[string][]string{"path": {".env"}}}},
	}
	engine, err := policy.NewEngine(cfg)
	if err != nil {
		b.Fatal(err)
	}
	act := policy.ActionContext{
		SessionID: "s", ServerID: "bench", ToolName: "read", Operation: "tools/call",
		Args: map[string]any{"path": "workspace/main.go"}, TrustState: "TRUSTED",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := engine.Evaluate(act); !d.Allowed {
			b.Fatalf("expected allow, got reason=%s failed=%v", d.ReasonCode, d.FailedRules)
		}
	}
}

func BenchmarkCatalogLookup(b *testing.B) {
	st := catalog.NewStore(catalog.DefaultLimits())
	if _, err := st.Publish("bench", "2026-07-28", []catalog.ToolDef{
		{Name: "read", Description: "d", InputSchema: benchSchema},
	}, true, time.Now().UTC()); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := st.Snapshot().Get("bench", "read"); !ok {
			b.Fatal("missing")
		}
	}
}

func BenchmarkTrustEvaluate(b *testing.B) {
	st, err := tooltrust.Open(b.TempDir() + "/trust.json")
	if err != nil {
		b.Fatal(err)
	}
	fp, err := fingerprint.Compute(fingerprint.Definition{ServerID: "bench", Name: "read", InputSchema: benchSchema})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := st.Enroll(tooltrust.EnrollOpts{ServerID: "bench", ToolName: "read", Fingerprint: fp}); err != nil {
		b.Fatal(err)
	}
	if err := st.Save(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if state, _ := st.Evaluate("bench", "read", fp); state != tooltrust.StateTrusted {
			b.Fatal("unexpected state")
		}
	}
}

// BenchmarkAuditAppendDurable measures the mandatory durable write path (fsync per record).
func BenchmarkAuditAppendDurable(b *testing.B) {
	j, err := audit.OpenJournal(b.TempDir()+"/audit.jsonl", nil)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = j.Close() })
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := j.Append(context.Background(), audit.EventInput{
			SessionID: "bench", RequestID: strconv.Itoa(i), ActionCategory: "TOOL_CALL",
			ServerID: "bench", TargetIdentity: "read", Decision: "ALLOW", ReasonCode: "POLICY_ALLOW", Outcome: "AUTHORIZED",
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGatewayEndToEnd(b *testing.B) {
	srv := &m1Server{t: b, tools: []map[string]any{
		toolObj("echo", "echo", `{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
	}}
	cfg := m1Config(b, "bench-srv", config.RuleConfig{
		ID: "allow", Effect: config.ActionAllow, ServerID: "bench-srv",
		ToolPattern: "echo", Operation: "tools/call",
	})
	h := newM1Harness(b, cfg, srv, nil)
	h.initialize()
	h.listTools("2")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp := h.call(strconv.Itoa(100+i), "echo", `{"text":"hello"}`)
		if resp.Error != nil {
			b.Fatalf("unexpected error: %+v", resp.Error)
		}
	}
}

// TestMission01_LatencyDistribution records per-request end-to-end latency percentiles.
// Percentiles are computed from individual observations, never from a mean.
func TestMission01_LatencyDistribution(t *testing.T) {
	if os.Getenv("KERNVEIL_PERF") != "1" {
		t.Skip("set KERNVEIL_PERF=1 to run the latency distribution")
	}
	srv := &m1Server{t: t, tools: []map[string]any{
		toolObj("echo", "echo", `{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
	}}
	cfg := m1Config(t, "perf-srv", config.RuleConfig{
		ID: "allow", Effect: config.ActionAllow, ServerID: "perf-srv",
		ToolPattern: "echo", Operation: "tools/call",
	})
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	const samples = 1000
	durations := make([]time.Duration, 0, samples)
	for i := 0; i < samples; i++ {
		start := time.Now()
		resp := h.call(strconv.Itoa(1000+i), "echo", `{"text":"hello"}`)
		durations = append(durations, time.Since(start))
		if resp.Error != nil {
			t.Fatalf("unexpected error at %d: %+v", i, resp.Error)
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p := func(q float64) time.Duration {
		idx := int(q * float64(len(durations)-1))
		return durations[idx]
	}
	var sum time.Duration
	for _, d := range durations {
		sum += d
	}
	t.Logf("LATENCY samples=%d p50=%s p95=%s p99=%s max=%s mean=%s upstream_calls=%d",
		samples, p(0.50), p(0.95), p(0.99), durations[len(durations)-1], sum/time.Duration(samples), srv.callCount())
}
