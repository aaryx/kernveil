package config_test

import (
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/config"
)

func TestValidate_Mission01Bounds(t *testing.T) {
	mutators := map[string]func(*config.Config){
		"mode":                func(c *config.Config) { c.Mode = "NOPE" },
		"confined mode":       func(c *config.Config) { c.Mode = config.ModeConfined },
		"policy version":      func(c *config.Config) { c.PolicyVersion = " " },
		"audit path":          func(c *config.Config) { c.Audit.Path = "" },
		"audit not mandatory": func(c *config.Config) { c.Audit.Mandatory = false },
		"server id":           func(c *config.Config) { c.Gateway.ServerID = "" },
		"max message":         func(c *config.Config) { c.Gateway.MaxMessageBytes = 10 },
		"max depth":           func(c *config.Config) { c.Gateway.MaxJSONDepth = 2 },
		"max inflight":        func(c *config.Config) { c.Gateway.MaxInFlightRequests = 0 },
		"timeout":             func(c *config.Config) { c.Gateway.RequestTimeoutMS = 1 },
		"shutdown":            func(c *config.Config) { c.Gateway.ShutdownGraceMS = 1 },
		"protocol versions":   func(c *config.Config) { c.Gateway.AllowedProtocolVersions = nil },
		"empty protocol":      func(c *config.Config) { c.Gateway.AllowedProtocolVersions = []string{" "} },
		"default action":      func(c *config.Config) { c.Policy.DefaultAction = config.ActionAllow },
		"rule id": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o"}}
		},
		"duplicate rule": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{
				{ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o"},
				{ID: "a", Effect: config.ActionDeny, ServerID: "s", ToolPattern: "t", Operation: "o"},
			}
		},
		"bad effect": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{ID: "a", Effect: "MAYBE", ServerID: "s", ToolPattern: "t", Operation: "o"}}
		},
		"rule server id": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{ID: "a", Effect: config.ActionAllow, ServerID: "", ToolPattern: "t", Operation: "o"}}
		},
		"rule tool": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "", Operation: "o"}}
		},
		"rule operation": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: ""}}
		},
		"pkg age":           func(c *config.Config) { c.SupplyChain.MinPackageAgeDays = 99999 },
		"version age":       func(c *config.Config) { c.SupplyChain.MinVersionAgeDays = 99999 },
		"http timeout":      func(c *config.Config) { c.SupplyChain.HTTPTimeoutMS = 1 },
		"response bytes":    func(c *config.Config) { c.SupplyChain.MaxResponseBytes = 1 },
		"catalog max tools": func(c *config.Config) { c.Catalog.MaxTools = 1000000 },
		"catalog schema":    func(c *config.Config) { c.Catalog.MaxSchemaBytes = 1 },
		"catalog desc":      func(c *config.Config) { c.Catalog.MaxDescriptionBytes = -1 },
		"catalog total":     func(c *config.Config) { c.Catalog.MaxTotalBytes = 1 },
		"catalog pages":     func(c *config.Config) { c.Catalog.MaxPages = 1000 },
		"trust path":        func(c *config.Config) { c.Trust.Path = "  " },
		"schema bytes":      func(c *config.Config) { c.SchemaValidation.MaxSchemaBytes = 1 },
		"schema depth":      func(c *config.Config) { c.SchemaValidation.MaxDepth = 1 },
		"rule fingerprint without trust": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ToolFingerprint: strings.Repeat("a", 64),
			}}
		},
		"rule bad fingerprint": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				RequireTrust: true, ToolFingerprint: "zz",
			}}
		},
		"arg allowed keys only without keys": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{AllowedKeysOnly: true},
			}}
		},
		"arg required excluded": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{AllowedKeysOnly: true, AllowedKeys: []string{"a"}, RequiredKeys: []string{"b"}},
			}}
		},
		"arg inverted range": func(c *config.Config) {
			minV, maxV := 10.0, 1.0
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{NumberRanges: map[string]config.NumericRange{"n": {Min: &minV, Max: &maxV}}},
			}}
		},
		"arg empty range": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{NumberRanges: map[string]config.NumericRange{"n": {}}},
			}}
		},
		"arg inverted length": func(c *config.Config) {
			minV, maxV := 10, 1
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{StringLengths: map[string]config.LengthRange{"s": {Min: &minV, Max: &maxV}}},
			}}
		},
		"arg empty enum": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{Enums: map[string][]string{"e": {}}},
			}}
		},
		"arg duplicate key": func(c *config.Config) {
			c.Policy.Rules = []config.RuleConfig{{
				ID: "a", Effect: config.ActionAllow, ServerID: "s", ToolPattern: "t", Operation: "o",
				ArgConstraints: &config.ArgConstraints{RequiredKeys: []string{"a", "a"}},
			}}
		},
	}
	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", name)
			}
		})
	}
}

func TestApplyDefaults(t *testing.T) {
	var cfg config.Config
	cfg.ApplyDefaults()
	if cfg.Catalog.MaxTools <= 0 || cfg.Catalog.MaxPages <= 0 || cfg.SchemaValidation.MaxDepth <= 0 || cfg.Trust.Path == "" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	var nilCfg *config.Config
	nilCfg.ApplyDefaults() // must not panic
}

func TestSchemaValidationEnabled(t *testing.T) {
	cfg := config.DefaultConfig()
	if !cfg.SchemaValidationEnabled() {
		t.Fatal("schema validation must default to enabled")
	}
	cfg.SchemaValidation.Disable = true
	if cfg.SchemaValidationEnabled() {
		t.Fatal("schema validation disable flag ignored")
	}
	var nilCfg *config.Config
	if nilCfg.SchemaValidationEnabled() {
		t.Fatal("nil config must not report schema validation enabled")
	}
}
