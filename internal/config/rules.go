package config

import (
	"fmt"
	"regexp"
	"strings"
)

var fingerprintPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// validateRuleSemantics enforces Mission 01 trust, fingerprint, and argument-rule
// invariants so an incoherent rule can never be compiled into an authorization path.
func (c *Config) validateRuleSemantics() error {
	for i, r := range c.Policy.Rules {
		if r.RequireTrust && r.Effect == ActionRequireApproval {
			return fmt.Errorf("policy.rules[%d]: require_trust with REQUIRE_APPROVAL is not supported", i)
		}
		if r.ToolFingerprint != "" {
			if !fingerprintPattern.MatchString(strings.ToLower(r.ToolFingerprint)) {
				return fmt.Errorf("policy.rules[%d].tool_fingerprint must be 64 lowercase hex characters", i)
			}
			if !r.RequireTrust {
				return fmt.Errorf("policy.rules[%d]: tool_fingerprint requires require_trust=true (a fingerprint bind alone does not establish trust)", i)
			}
		}
		if r.Effect == ActionDeny && r.ArgConstraints != nil {
			// DENY rules match when their constraints hold, so "safety-style" constraints
			// describe the *opposite* condition and would deny every call that is not
			// prohibited. Require positive matchers instead of silently inverting intent.
			ac := r.ArgConstraints
			if len(ac.DeniedKeys) > 0 || len(ac.DeniedSubstrings) > 0 || ac.AllowedKeysOnly {
				return fmt.Errorf("policy.rules[%d]: DENY rules must express prohibited conditions with positive matchers (exact, contains, prefixes, enums, required_keys); denied_keys, denied_substrings and allowed_keys_only are inverted for DENY and would deny unrelated calls", i)
			}
		}
		if err := validateArgConstraints(i, r.ArgConstraints); err != nil {
			return err
		}
	}
	return nil
}

func validateArgConstraints(ruleIndex int, ac *ArgConstraints) error {
	if ac == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(field string, keys ...string) error {
		for _, k := range keys {
			if strings.TrimSpace(k) == "" {
				return fmt.Errorf("policy.rules[%d].arg_constraints.%s contains an empty key", ruleIndex, field)
			}
			tag := field + "\x00" + k
			if _, dup := seen[tag]; dup {
				return fmt.Errorf("policy.rules[%d].arg_constraints.%s lists %q more than once", ruleIndex, field, k)
			}
			seen[tag] = struct{}{}
		}
		return nil
	}
	if err := add("allowed_keys", ac.AllowedKeys...); err != nil {
		return err
	}
	if err := add("present_keys", ac.PresentKeys...); err != nil {
		return err
	}
	if err := add("required_keys", ac.RequiredKeys...); err != nil {
		return err
	}
	if err := add("denied_keys", ac.DeniedKeys...); err != nil {
		return err
	}
	if ac.AllowedKeysOnly && len(ac.AllowedKeys) == 0 {
		return fmt.Errorf("policy.rules[%d].arg_constraints: allowed_keys_only requires allowed_keys", ruleIndex)
	}
	if ac.AllowedKeysOnly {
		allowed := make(map[string]struct{}, len(ac.AllowedKeys))
		for _, k := range ac.AllowedKeys {
			allowed[k] = struct{}{}
		}
		for _, k := range ac.RequiredKeys {
			if _, ok := allowed[k]; !ok {
				return fmt.Errorf("policy.rules[%d].arg_constraints: required key %q is excluded by allowed_keys_only", ruleIndex, k)
			}
		}
	}
	for key, rangeVals := range ac.Enums {
		if strings.TrimSpace(key) == "" || len(rangeVals) == 0 {
			return fmt.Errorf("policy.rules[%d].arg_constraints.enums requires non-empty key and values", ruleIndex)
		}
	}
	for key, r := range ac.NumberRanges {
		if strings.TrimSpace(key) == "" {
			return fmt.Errorf("policy.rules[%d].arg_constraints.number_ranges contains an empty key", ruleIndex)
		}
		if r.Min == nil && r.Max == nil {
			return fmt.Errorf("policy.rules[%d].arg_constraints.number_ranges[%q] needs min or max", ruleIndex, key)
		}
		if r.Min != nil && r.Max != nil && *r.Min > *r.Max {
			return fmt.Errorf("policy.rules[%d].arg_constraints.number_ranges[%q] min exceeds max", ruleIndex, key)
		}
	}
	for key, r := range ac.StringLengths {
		if strings.TrimSpace(key) == "" {
			return fmt.Errorf("policy.rules[%d].arg_constraints.string_lengths contains an empty key", ruleIndex)
		}
		if r.Min == nil && r.Max == nil {
			return fmt.Errorf("policy.rules[%d].arg_constraints.string_lengths[%q] needs min or max", ruleIndex, key)
		}
		if r.Min != nil && *r.Min < 0 {
			return fmt.Errorf("policy.rules[%d].arg_constraints.string_lengths[%q] min must be non-negative", ruleIndex, key)
		}
		if r.Min != nil && r.Max != nil && *r.Min > *r.Max {
			return fmt.Errorf("policy.rules[%d].arg_constraints.string_lengths[%q] min exceeds max", ruleIndex, key)
		}
	}
	return nil
}

// Conflict describes a policy rule pairing whose allow effect can never take effect.
type Conflict struct {
	RuleA  string `json:"rule_a"`
	RuleB  string `json:"rule_b"`
	Detail string `json:"detail"`
}

// ValidateConflicts reports allow/deny rule pairs that are identical on every match
// dimension, making the allow rule unreachable under deny precedence. It is advisory:
// runtime decisions remain deny-precedence correct either way.
func ValidateConflicts(c *Config) []Conflict {
	if c == nil {
		return nil
	}
	var conflicts []Conflict
	rules := c.Policy.Rules
	for i := 0; i < len(rules); i++ {
		for j := i + 1; j < len(rules); j++ {
			a, b := rules[i], rules[j]
			if a.Effect == b.Effect {
				continue
			}
			allowRule, denyRule := a, b
			if allowRule.Effect != ActionAllow {
				allowRule, denyRule = b, a
			}
			if denyRule.Effect != ActionDeny {
				continue
			}
			if a.ServerID != b.ServerID || a.ToolPattern != b.ToolPattern ||
				a.Operation != b.Operation || a.Capability != b.Capability {
				continue
			}
			if !argConstraintsEqual(a.ArgConstraints, b.ArgConstraints) {
				continue
			}
			if a.RequireTrust != b.RequireTrust || !strings.EqualFold(a.ToolFingerprint, b.ToolFingerprint) {
				continue
			}
			conflicts = append(conflicts, Conflict{
				RuleA:  allowRule.ID,
				RuleB:  denyRule.ID,
				Detail: fmt.Sprintf("allow rule %q is unreachable because deny rule %q matches identically", allowRule.ID, denyRule.ID),
			})
		}
	}
	return conflicts
}

func argConstraintsEqual(a, b *ArgConstraints) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return canonicalArgConstraints(a) == canonicalArgConstraints(b)
}

func canonicalArgConstraints(ac *ArgConstraints) string {
	var sb strings.Builder
	appendSlice := func(name string, vals []string) {
		sorted := append([]string(nil), vals...)
		sortStrings(sorted)
		sb.WriteString(name)
		sb.WriteByte('=')
		sb.WriteString(strings.Join(sorted, "\x1f"))
		sb.WriteByte('\x1e')
	}
	appendSlice("allowed", ac.AllowedKeys)
	appendSlice("present", ac.PresentKeys)
	appendSlice("required", ac.RequiredKeys)
	appendSlice("denied", ac.DeniedKeys)
	fmt.Fprintf(&sb, "allowedonly=%t\x1e", ac.AllowedKeysOnly)
	appendMapSlice := func(name string, m map[string][]string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			vals := append([]string(nil), m[k]...)
			sortStrings(vals)
			sb.WriteString(name + ":" + k + "=" + strings.Join(vals, "\x1f") + "\x1e")
		}
	}
	appendMapSlice("exact", nil)
	for k, v := range ac.Exact {
		sb.WriteString("exact:" + k + "=" + v + "\x1e")
	}
	appendMapSlice("prefixes", ac.Prefixes)
	appendMapSlice("contains", ac.Contains)
	appendMapSlice("deniedsubs", ac.DeniedSubstrings)
	appendMapSlice("enums", ac.Enums)
	for k, v := range ac.NumberRanges {
		lo, hi := "nil", "nil"
		if v.Min != nil {
			lo = fmt.Sprintf("%v", *v.Min)
		}
		if v.Max != nil {
			hi = fmt.Sprintf("%v", *v.Max)
		}
		sb.WriteString("numrange:" + k + "=" + lo + ".." + hi + "\x1e")
	}
	for k, v := range ac.StringLengths {
		lo, hi := "nil", "nil"
		if v.Min != nil {
			lo = fmt.Sprintf("%d", *v.Min)
		}
		if v.Max != nil {
			hi = fmt.Sprintf("%d", *v.Max)
		}
		sb.WriteString("strlen:" + k + "=" + lo + ".." + hi + "\x1e")
	}
	return sb.String()
}

func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}
