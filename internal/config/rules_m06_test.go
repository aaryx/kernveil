package config_test

import (
	"testing"

	"github.com/kernveil/kernveil/internal/config"
)

func TestValidateConflicts_AndCanonicalArgConstraints(t *testing.T) {
	if got := config.ValidateConflicts(nil); len(got) != 0 {
		t.Fatalf("expected nil conflicts for nil config, got %+v", got)
	}
	fZero, fTen := 0.0, 10.0
	iOne, iMax := 1, 64
	cfg := config.DefaultConfig()
	cfg.Policy.Rules = []config.RuleConfig{
		{
			ID: "allow-r", Effect: config.ActionAllow, ServerID: "srv",
			ToolPattern: "read", Operation: "tools/call", Capability: "fs:read",
			ArgConstraints: &config.ArgConstraints{
				AllowedKeys:   []string{"b", "a"},
				PresentKeys:   []string{"a"},
				RequiredKeys:  []string{"a"},
				Exact:         map[string]string{"mode": "ro"},
				Prefixes:      map[string][]string{"a": {"/srv/w2", "/srv/w1"}},
				Contains:      map[string][]string{"a": {"srv"}},
				Enums:         map[string][]string{"mode": {"ro", "rw"}},
				NumberRanges:  map[string]config.NumericRange{"limit": {Min: &fZero, Max: &fTen}},
				StringLengths: map[string]config.LengthRange{"a": {Min: &iOne, Max: &iMax}},
			},
		},
		{
			ID: "deny-r", Effect: config.ActionDeny, ServerID: "srv",
			ToolPattern: "read", Operation: "tools/call", Capability: "fs:read",
			ArgConstraints: &config.ArgConstraints{
				AllowedKeys:   []string{"a", "b"},
				PresentKeys:   []string{"a"},
				RequiredKeys:  []string{"a"},
				Exact:         map[string]string{"mode": "ro"},
				Prefixes:      map[string][]string{"a": {"/srv/w1", "/srv/w2"}},
				Contains:      map[string][]string{"a": {"srv"}},
				Enums:         map[string][]string{"mode": {"rw", "ro"}},
				NumberRanges:  map[string]config.NumericRange{"limit": {Min: &fZero, Max: &fTen}},
				StringLengths: map[string]config.LengthRange{"a": {Min: &iOne, Max: &iMax}},
			},
		},
		{
			ID: "allow-diff", Effect: config.ActionAllow, ServerID: "srv",
			ToolPattern: "other", Operation: "tools/call",
		},
	}
	conflicts := config.ValidateConflicts(cfg)
	if len(conflicts) != 1 || conflicts[0].RuleA != "allow-r" || conflicts[0].RuleB != "deny-r" {
		t.Fatalf("expected exact 1 unreachable conflict between allow-r and deny-r, got %+v", conflicts)
	}
}
