package policy_test

import (
	"testing"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/policy"
)

const fpOK = "1111111111111111111111111111111111111111111111111111111111111111"
const fpOther = "2222222222222222222222222222222222222222222222222222222222222222"

func trustCfg() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Policy.Rules = []config.RuleConfig{
		{
			ID: "allow-trusted", Effect: config.ActionAllow, ServerID: "srv",
			ToolPattern: "deploy", Operation: "tools/call",
			RequireTrust: true, ToolFingerprint: fpOK,
		},
		{
			ID: "allow-typed", Effect: config.ActionAllow, ServerID: "srv",
			ToolPattern: "query", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{
				RequiredKeys:    []string{"table"},
				Enums:           map[string][]string{"op": {"select"}},
				NumberRanges:    map[string]config.NumericRange{"limit": {Max: ptrFloat(100)}},
				StringLengths:   map[string]config.LengthRange{"table": {Max: ptrInt(32)}},
				AllowedKeysOnly: true,
				AllowedKeys:     []string{"table", "op", "limit"},
			},
		},
	}
	return cfg
}

func ptrFloat(v float64) *float64 { return &v }
func ptrInt(v int) *int           { return &v }

func TestTrustAndFingerprintBinding(t *testing.T) {
	e, err := policy.NewEngine(trustCfg())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		state     string
		fp        string
		wantAllow bool
		wantCode  string
	}{
		{"trusted exact fingerprint", "TRUSTED", fpOK, true, policy.ReasonExplicitAllow},
		{"trusted wrong fingerprint", "TRUSTED", fpOther, false, policy.ReasonFingerprintMismatch},
		{"changed state", "CHANGED", fpOK, false, policy.ReasonTrustRequired},
		{"revoked state", "REVOKED", fpOK, false, policy.ReasonTrustRequired},
		{"unknown state", "UNKNOWN", fpOK, false, policy.ReasonTrustRequired},
		{"unavailable state", "UNAVAILABLE", fpOK, false, policy.ReasonTrustRequired},
		{"missing state", "", fpOK, false, policy.ReasonTrustRequired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := e.Evaluate(policy.ActionContext{
				ServerID: "srv", ToolName: "deploy", Operation: "tools/call",
				TrustState: tc.state, Fingerprint: tc.fp,
			})
			if d.Allowed != tc.wantAllow || d.ReasonCode != tc.wantCode {
				t.Fatalf("got allowed=%v code=%s, want %v %s (%s)", d.Allowed, d.ReasonCode, tc.wantAllow, tc.wantCode, d.Explanation)
			}
		})
	}
}

func TestUnknownTrustStateFailsClosed(t *testing.T) {
	e, _ := policy.NewEngine(trustCfg())
	d := e.Evaluate(policy.ActionContext{
		ServerID: "srv", ToolName: "query", Operation: "tools/call",
		TrustState: "SOMETHING_ELSE", Args: map[string]any{"table": "t"},
	})
	if d.Allowed || d.ReasonCode != policy.ReasonTrustStateInvalid {
		t.Fatalf("unrecognized trust state must fail closed, got %+v", d)
	}
}

func TestTypedArgumentRules(t *testing.T) {
	e, _ := policy.NewEngine(trustCfg())
	allow := []map[string]any{
		{"table": "users"},
		{"table": "users", "op": "select"},
		{"table": "users", "op": "select", "limit": 10},
	}
	for _, args := range allow {
		d := e.Evaluate(policy.ActionContext{ServerID: "srv", ToolName: "query", Operation: "tools/call", Args: args})
		if !d.Allowed {
			t.Fatalf("expected allow for %+v: %s", args, d.Explanation)
		}
	}
	deny := []map[string]any{
		{},                                 // missing required
		{"table": "users", "op": "delete"}, // enum mismatch
		{"table": "users", "op": "select", "limit": 1000},   // numeric range
		{"table": "users", "op": "select", "extra": "x"},    // allowed_keys_only
		{"table": string(make([]byte, 40)), "op": "select"}, // string length
		{"table": 42, "op": "select"},                       // wrong type
	}
	for _, args := range deny {
		d := e.Evaluate(policy.ActionContext{ServerID: "srv", ToolName: "query", Operation: "tools/call", Args: args})
		if d.Allowed {
			t.Fatalf("expected denial for %+v", args)
		}
		if len(d.FailedRules) == 0 {
			t.Fatalf("expected explainable failed rules for %+v", args)
		}
	}
}

func TestGlobalTrustRequirement(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Gateway.ServerID = "srv"
	cfg.Trust.Required = true
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "allow-all", Effect: config.ActionAllow, ServerID: "srv", ToolPattern: "*", Operation: "tools/call"},
	}
	e, err := policy.NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := e.Evaluate(policy.ActionContext{ServerID: "srv", ToolName: "x", Operation: "tools/call"})
	if d.Allowed || d.ReasonCode != policy.ReasonTrustRequired {
		t.Fatalf("global trust requirement must deny untrusted tools, got %+v", d)
	}
}

func TestSimulationIsMarkedAndDoesNotAuthorize(t *testing.T) {
	e, _ := policy.NewEngine(trustCfg())
	d := e.Simulate(policy.ActionContext{
		ServerID: "srv", ToolName: "deploy", Operation: "tools/call",
		TrustState: "TRUSTED", Fingerprint: fpOK,
	})
	if !d.Allowed || !d.Simulated {
		t.Fatalf("expected allowed, simulated decision, got %+v", d)
	}
	// A simulation of a denied action must remain denied: it never invents authority.
	denied := e.Simulate(policy.ActionContext{
		ServerID: "srv", ToolName: "deploy", Operation: "tools/call",
		TrustState: "REVOKED", Fingerprint: fpOK,
	})
	if denied.Allowed || !denied.Simulated {
		t.Fatalf("simulation must not authorize, got %+v", denied)
	}
}

func TestConfigRejectsFingerprintWithoutTrust(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Policy.Rules = []config.RuleConfig{{
		ID: "bad", Effect: config.ActionAllow, ServerID: "srv", ToolPattern: "t",
		Operation: "tools/call", ToolFingerprint: fpOK,
	}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected rejection of tool_fingerprint without require_trust")
	}
}

func TestConflictValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "a-allow", Effect: config.ActionAllow, ServerID: "srv", ToolPattern: "t", Operation: "tools/call"},
		{ID: "a-deny", Effect: config.ActionDeny, ServerID: "srv", ToolPattern: "t", Operation: "tools/call"},
	}
	conflicts := config.ValidateConflicts(cfg)
	if len(conflicts) != 1 {
		t.Fatalf("expected 1 unreachable allow conflict, got %+v", conflicts)
	}

	// Different argument constraints mean the allow rule is reachable.
	cfg2 := config.DefaultConfig()
	cfg2.Policy.Rules = []config.RuleConfig{
		{ID: "allow", Effect: config.ActionAllow, ServerID: "srv", ToolPattern: "t", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{Exact: map[string]string{"mode": "read"}}},
		{ID: "deny", Effect: config.ActionDeny, ServerID: "srv", ToolPattern: "t", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{Exact: map[string]string{"mode": "write"}}},
	}
	if got := config.ValidateConflicts(cfg2); len(got) != 0 {
		t.Fatalf("unexpected conflicts: %+v", got)
	}
}

func FuzzPolicyTrustNeverAllowsUntrusted(f *testing.F) {
	f.Add("TRUSTED", fpOK)
	f.Add("UNKNOWN", fpOK)
	f.Add("REVOKED", fpOther)
	e, err := policy.NewEngine(trustCfg())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, state, fp string) {
		d := e.Evaluate(policy.ActionContext{
			ServerID: "srv", ToolName: "deploy", Operation: "tools/call",
			TrustState: state, Fingerprint: fp,
		})
		// Invariant: allow for this rule is possible only with exact trust+fingerprint.
		if d.Allowed && (state != "TRUSTED" || fp != fpOK) {
			t.Fatalf("rule allowed with trust=%q fp=%q", state, fp)
		}
	})
}
