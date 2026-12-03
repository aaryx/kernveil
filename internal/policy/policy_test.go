package policy_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/policy"
)

func testPolicyConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Policy.Rules = []config.RuleConfig{
		{
			ID:          "allow-ws",
			Effect:      config.ActionAllow,
			ServerID:    "srv",
			ToolPattern: "fs_*",
			Operation:   "tools/call",
			ArgConstraints: &config.ArgConstraints{
				AllowedKeysOnly:  true,
				AllowedKeys:      []string{"path"},
				Prefixes:         map[string][]string{"path": {"./workspace/"}},
				DeniedSubstrings: map[string][]string{"path": {".."}},
			},
		},
		{
			ID:          "deny-env",
			Effect:      config.ActionDeny,
			ServerID:    "srv",
			ToolPattern: "fs_*",
			Operation:   "tools/call",
			ArgConstraints: &config.ArgConstraints{
				Contains: map[string][]string{"path": {".env"}},
			},
		},
		{
			ID:          "deny-force-key",
			Effect:      config.ActionDeny,
			ServerID:    "srv",
			ToolPattern: "*",
			Operation:   "tools/call",
			ArgConstraints: &config.ArgConstraints{
				PresentKeys: []string{"sudo", "bypass"},
			},
		},
		{
			ID:          "allow-status-exact",
			Effect:      config.ActionAllow,
			ServerID:    "srv",
			ToolPattern: "status_check",
			Operation:   "tools/call",
			Capability:  "read",
			ArgConstraints: &config.ArgConstraints{
				Exact:      map[string]string{"format": "json"},
				DeniedKeys: []string{"raw"},
			},
		},
		{
			ID:          "approval-write",
			Effect:      config.ActionRequireApproval,
			ServerID:    "srv",
			ToolPattern: "fs_write",
			Operation:   "tools/call",
		},
	}
	return cfg
}

func TestEngine_EvaluatePrecedenceAndDeterminism(t *testing.T) {
	eng, err := policy.NewEngine(testPolicyConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	cases := []struct {
		name       string
		act        policy.ActionContext
		wantAllow  bool
		wantReason string
	}{
		{
			name: "allowed_workspace_read",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call",
				Args: map[string]any{"path": "./workspace/main.go"},
			},
			wantAllow:  true,
			wantReason: policy.ReasonExplicitAllow,
		},
		{
			name: "deny_overrides_allow_for_env",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call",
				Args: map[string]any{"path": "./workspace/.env"},
			},
			wantAllow:  false,
			wantReason: policy.ReasonExplicitDeny,
		},
		{
			name: "present_keys_deny_overrides_allow",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "status_check", Operation: "tools/call", Capability: "read",
				Args: map[string]any{"format": "json", "bypass": true},
			},
			wantAllow:  false,
			wantReason: policy.ReasonExplicitDeny,
		},
		{
			name: "exact_and_capability_allow",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "status_check", Operation: "tools/call", Capability: "read",
				Args: map[string]any{"format": "json"},
			},
			wantAllow:  true,
			wantReason: policy.ReasonExplicitAllow,
		},
		{
			name: "denied_key_blocks_allow",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "status_check", Operation: "tools/call", Capability: "read",
				Args: map[string]any{"format": "json", "raw": "1"},
			},
			wantAllow:  false,
			wantReason: policy.ReasonDefaultDeny,
		},
		{
			name: "traversal_rejected_default_deny",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call",
				Args: map[string]any{"path": "./workspace/../etc/passwd"},
			},
			wantAllow:  false,
			wantReason: policy.ReasonDefaultDeny,
		},
		{
			name: "require_approval_fails_closed_without_capability",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "fs_write", Operation: "tools/call",
				Args: map[string]any{"path": "./workspace/out.txt"},
			},
			wantAllow:  false,
			wantReason: policy.ReasonApprovalRequired,
		},
		{
			name: "unknown_tool_default_deny",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "shell_exec", Operation: "tools/call",
			},
			wantAllow:  false,
			wantReason: policy.ReasonDefaultDeny,
		},
		{
			name: "unknown_operation_denied",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "srv", ToolName: "fs_read", Operation: "",
			},
			wantAllow:  false,
			wantReason: policy.ReasonUnknownOperation,
		},
		{
			name: "missing_server_id_denied",
			act: policy.ActionContext{
				SessionID: "s1", ServerID: "", ToolName: "fs_read", Operation: "tools/call",
			},
			wantAllow:  false,
			wantReason: policy.ReasonInvalidContext,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := eng.Evaluate(tc.act)
			if d.Allowed != tc.wantAllow {
				t.Fatalf("Allowed=%v, want %v (reason=%s, expl=%s)", d.Allowed, tc.wantAllow, d.ReasonCode, d.Explanation)
			}
			if d.ReasonCode != tc.wantReason {
				t.Fatalf("ReasonCode=%q, want %q", d.ReasonCode, tc.wantReason)
			}
		})
	}
}

func TestEngine_RulePermutationInvarianceAndMonitorMode(t *testing.T) {
	cfg1 := testPolicyConfig()
	cfg2 := testPolicyConfig()
	// Reverse rule order; evaluation outcome must remain identical.
	for i, j := 0, len(cfg2.Policy.Rules)-1; i < j; i, j = i+1, j-1 {
		cfg2.Policy.Rules[i], cfg2.Policy.Rules[j] = cfg2.Policy.Rules[j], cfg2.Policy.Rules[i]
	}

	e1, _ := policy.NewEngine(cfg1)
	e2, _ := policy.NewEngine(cfg2)

	probes := []policy.ActionContext{
		{SessionID: "s", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call", Args: map[string]any{"path": "./workspace/a.go"}},
		{SessionID: "s", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call", Args: map[string]any{"path": "./workspace/.env"}},
		{SessionID: "s", ServerID: "srv", ToolName: "fs_write", Operation: "tools/call", Args: map[string]any{"path": "./workspace/x"}},
		{SessionID: "s", ServerID: "srv", ToolName: "unknown", Operation: "tools/call"},
	}
	for i, p := range probes {
		d1 := e1.Evaluate(p)
		d2 := e2.Evaluate(p)
		if d1.Allowed != d2.Allowed || d1.ReasonCode != d2.ReasonCode || fmt.Sprint(d1.MatchedRules) != fmt.Sprint(d2.MatchedRules) {
			t.Fatalf("probe %d order-dependent: %+v vs %+v", i, d1, d2)
		}
	}

	monCfg := testPolicyConfig()
	monCfg.Mode = config.ModeMonitor
	monEng, err := policy.NewEngine(monCfg)
	if err != nil {
		t.Fatal(err)
	}
	md := monEng.Evaluate(probes[1])
	if md.Allowed || !md.MonitorNonBlocking || md.ReasonCode != policy.ReasonMonitorWouldDeny {
		t.Fatalf("expected monitor non-blocking marker, got %+v", md)
	}
	ma := monEng.Evaluate(probes[2])
	if ma.Allowed || !ma.RequiresApproval || !ma.MonitorNonBlocking || ma.ReasonCode != policy.ReasonMonitorApprovalRequired {
		t.Fatalf("expected monitor approval marker with Allowed=false, got %+v", ma)
	}

	// Hard DENY must override REQUIRE_APPROVAL rule when both match.
	cfgDenyAndApp := testPolicyConfig()
	cfgDenyAndApp.Policy.Rules = append(cfgDenyAndApp.Policy.Rules, config.RuleConfig{
		ID:          "deny-write-secrets",
		Effect:      config.ActionDeny,
		ServerID:    "srv",
		ToolPattern: "fs_write",
		Operation:   "tools/call",
		ArgConstraints: &config.ArgConstraints{
			Contains: map[string][]string{"path": {".env"}},
		},
	})
	engBoth, err := policy.NewEngine(cfgDenyAndApp)
	if err != nil {
		t.Fatal(err)
	}
	denyRes := engBoth.Evaluate(policy.ActionContext{
		SessionID: "s1", ServerID: "srv", ToolName: "fs_write", Operation: "tools/call",
		Args: map[string]any{"path": "./workspace/.env"},
	})
	if denyRes.Allowed || denyRes.RequiresApproval || denyRes.ReasonCode != policy.ReasonExplicitDeny {
		t.Fatalf("DENY must override REQUIRE_APPROVAL, got %+v", denyRes)
	}
	simRes := engBoth.Simulate(policy.ActionContext{
		SessionID: "s1", ServerID: "srv", ToolName: "fs_write", Operation: "tools/call",
		Args: map[string]any{"path": "./workspace/ok.txt"},
	})
	if simRes.Allowed || !simRes.RequiresApproval || !simRes.Simulated || simRes.ReasonCode != policy.ReasonApprovalRequired {
		t.Fatalf("Simulate must reflect REQUIRE_APPROVAL fail-closed without executing or granting allow: %+v", simRes)
	}
}

func TestEngine_ConcurrentDeterminism(t *testing.T) {
	eng, err := policy.NewEngine(testPolicyConfig())
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	act := policy.ActionContext{
		SessionID: "s1", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call",
		Args: map[string]any{"path": "./workspace/.env"},
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				d := eng.Evaluate(act)
				if d.Allowed || d.ReasonCode != policy.ReasonExplicitDeny {
					t.Errorf("non-deterministic decision: %+v", d)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzPolicyEvaluate(f *testing.F) {
	f.Add("srv", "fs_read", "tools/call", "./workspace/main.go")
	f.Add("srv", "fs_read", "tools/call", "./workspace/.env")
	f.Add("", "fs_read", "", "../etc/passwd")
	eng, _ := policy.NewEngine(testPolicyConfig())
	f.Fuzz(func(t *testing.T, serverID, tool, op, path string) {
		act := policy.ActionContext{
			SessionID: "fuzz",
			ServerID:  serverID,
			ToolName:  tool,
			Operation: op,
			Args:      map[string]any{"path": path},
		}
		d1 := eng.Evaluate(act)
		d2 := eng.Evaluate(act)
		if d1.Allowed != d2.Allowed || d1.ReasonCode != d2.ReasonCode {
			t.Fatalf("non-deterministic policy decision")
		}
		// Hard deny invariant: any path containing .env on srv/fs_read/tools/call must NEVER allow.
		if serverID == "srv" && tool == "fs_read" && op == "tools/call" && d1.Allowed {
			if len(path) >= 4 {
				for i := 0; i <= len(path)-4; i++ {
					if path[i:i+4] == ".env" {
						t.Fatalf("hard deny violated for .env path %q", path)
					}
				}
			}
		}
	})
}

func BenchmarkPolicyEvaluate(b *testing.B) {
	eng, err := policy.NewEngine(testPolicyConfig())
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	act := policy.ActionContext{
		SessionID: "s1", ServerID: "srv", ToolName: "fs_read", Operation: "tools/call",
		Args: map[string]any{"path": "./workspace/file.go"},
	}
	b.ReportAllocs()
	for b.Loop() {
		d := eng.Evaluate(act)
		if !d.Allowed {
			b.Fatal("expected allow")
		}
	}
}
