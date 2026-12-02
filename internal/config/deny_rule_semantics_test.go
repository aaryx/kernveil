package config_test

import (
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/config"
)

func TestDenyRuleRejectsInvertedConstraints(t *testing.T) {
	cases := map[string]*config.ArgConstraints{
		"denied_keys":       {DeniedKeys: []string{"sudo"}},
		"denied_substrings": {DeniedSubstrings: map[string][]string{"path": {".."}}},
		"allowed_keys_only": {AllowedKeysOnly: true, AllowedKeys: []string{"path"}},
	}
	for name, ac := range cases {
		cfg := config.DefaultConfig()
		cfg.Policy.Rules = []config.RuleConfig{
			{ID: "deny", Effect: config.ActionDeny, ServerID: "s", ToolPattern: "t", Operation: "tools/call", ArgConstraints: ac},
		}
		err := cfg.Validate()
		if err == nil {
			t.Fatalf("%s: expected DENY constraint rejection", name)
		}
		if !strings.Contains(err.Error(), "DENY rules must express prohibited conditions") {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
	}
}

func TestDenyRuleAllowsPositiveMatchers(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Policy.Rules = []config.RuleConfig{
		{ID: "deny-env", Effect: config.ActionDeny, ServerID: "s", ToolPattern: "read", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{Contains: map[string][]string{"path": {".env"}}}},
		{ID: "deny-mode", Effect: config.ActionDeny, ServerID: "s", ToolPattern: "read", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{Exact: map[string]string{"mode": "write"}}},
		{ID: "deny-present", Effect: config.ActionDeny, ServerID: "s", ToolPattern: "shell", Operation: "tools/call",
			ArgConstraints: &config.ArgConstraints{PresentKeys: []string{"sudo"}}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("positive DENY matchers rejected: %v", err)
	}
}
