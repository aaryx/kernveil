package integration_test

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/audit"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

// TestMission01_Endurance runs a bounded mixed workload and verifies that only
// authorized operations reach the synthetic upstream. It is opt-in via
// KERNVEIL_ENDURANCE=1 so the default regression suite stays fast.
func TestMission01_Endurance(t *testing.T) {
	if os.Getenv("KERNVEIL_ENDURANCE") != "1" {
		t.Skip("set KERNVEIL_ENDURANCE=1 to run the endurance workload")
	}
	total := 10000
	if raw := os.Getenv("KERNVEIL_ENDURANCE_OPS"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 200000 {
			total = v
		}
	}

	srv := &m1Server{t: t, tools: []map[string]any{
		toolObj("echo", "echo", `{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
		toolObj("danger", "denied tool", `{"type":"object"}`),
	}}
	cfg := m1Config(t, "endurance-srv",
		config.RuleConfig{
			ID: "allow-echo-trusted", Effect: config.ActionAllow, ServerID: "endurance-srv",
			ToolPattern: "echo", Operation: "tools/call", RequireTrust: true,
		},
		config.RuleConfig{
			ID: "deny-danger", Effect: config.ActionDeny, ServerID: "endurance-srv",
			ToolPattern: "danger", Operation: "tools/call",
		},
	)
	cfg.Gateway.RequestTimeoutMS = 3000

	beforeGoroutines := runtime.NumGoroutine()
	h := newM1Harness(t, cfg, srv, nil)
	h.initialize()
	h.listTools("2")

	entry, ok := h.gw.CatalogSnapshot().Get("endurance-srv", "echo")
	if !ok {
		t.Fatal("echo tool not discovered")
	}
	admin, err := tooltrust.Open(cfg.Trust.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Enroll(tooltrust.EnrollOpts{ServerID: "endurance-srv", ToolName: "echo", Fingerprint: entry.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Save(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	var expectedAllowed, observedUpstream int
	var denials, schemaRejects, capabilityRejects, refreshes, unexpected int
	start := time.Now()

	nextID := 100
	for i := 0; i < total; i++ {
		nextID++
		switch i % 100 {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
			20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37,
			38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
			56, 57, 58, 59:
			expectedAllowed++
			resp := h.call(strconv.Itoa(nextID), "echo", `{"text":"hello"}`)
			if resp.Error != nil {
				unexpected++
			}
		case 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74:
			denials++
			resp := h.call(strconv.Itoa(nextID), "danger", `{}`)
			if resp.Error == nil {
				unexpected++
			}
		case 75, 76, 77, 78, 79, 80, 81, 82, 83, 84:
			schemaRejects++
			resp := h.call(strconv.Itoa(nextID), "echo", `{"text":123}`)
			if resp.Error == nil {
				unexpected++
			}
		case 85, 86, 87, 88, 89, 90, 91:
			capabilityRejects++
			resp := h.send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"resources/list"}`, nextID))
			if resp.Error == nil {
				unexpected++
			}
		default:
			refreshes++
			h.listTools(strconv.Itoa(nextID))
		}
	}
	elapsed := time.Since(start)
	observedUpstream = int(srv.callCount())

	if observedUpstream != expectedAllowed {
		t.Fatalf("unauthorized dispatch detected: expected %d upstream calls, observed %d", expectedAllowed, observedUpstream)
	}
	if unexpected != 0 {
		t.Fatalf("%d operations produced unexpected responses", unexpected)
	}

	// Audit chain must remain internally consistent under sustained load.
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not shut down")
	}
	_ = h.journal.Close()
	vr, err := audit.VerifyFile(cfg.Audit.Path)
	if err != nil || !vr.Valid {
		t.Fatalf("audit chain invalid after endurance run: %+v err=%v", vr, err)
	}

	time.Sleep(100 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()

	t.Logf("ENDURANCE total=%d allowed=%d upstream=%d denials=%d schema_rejects=%d capability_rejects=%d refreshes=%d unexpected=%d audit_records=%d elapsed=%s goroutines_before=%d goroutines_after=%d",
		total, expectedAllowed, observedUpstream, denials, schemaRejects, capabilityRejects, refreshes, unexpected, vr.RecordCount, elapsed, beforeGoroutines, afterGoroutines)
	if afterGoroutines > beforeGoroutines+8 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", beforeGoroutines, afterGoroutines)
	}
}

var _ = context.Background
