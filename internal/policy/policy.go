// Package policy implements deterministic, default-deny, deny-precedence authorization.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/tooltrust"
)

const (
	ReasonExplicitAllow              = "POLICY_EXPLICIT_ALLOW"
	ReasonExplicitDeny               = "POLICY_EXPLICIT_DENY"
	ReasonDefaultDeny                = "POLICY_DEFAULT_DENY"
	ReasonApprovalRequired           = "APPROVAL_REQUIRED"
	ReasonApprovalPending            = "APPROVAL_PENDING"
	ReasonApprovalDenied             = "APPROVAL_DENIED"
	ReasonApprovalExpired            = "APPROVAL_EXPIRED"
	ReasonApprovalRevoked            = "APPROVAL_REVOKED"
	ReasonApprovalAlreadyConsumed    = "APPROVAL_ALREADY_CONSUMED"
	ReasonApprovalScopeMismatch      = "APPROVAL_SCOPE_MISMATCH"
	ReasonApprovalPolicyChanged      = "APPROVAL_POLICY_CHANGED"
	ReasonApprovalSignatureInvalid   = "APPROVAL_SIGNATURE_INVALID"
	ReasonApprovalIssuerUntrusted    = "APPROVAL_ISSUER_UNTRUSTED"
	ReasonApprovalSessionMismatch    = "APPROVAL_SESSION_MISMATCH"
	ReasonApprovalStorageUnavailable = "APPROVAL_STORAGE_UNAVAILABLE"
	ReasonMonitorApprovalRequired    = "MONITOR_APPROVAL_REQUIRED"
	ReasonApprovalUnsupported        = "APPROVAL_UNSUPPORTED_FAIL_CLOSED"
	ReasonUnknownOperation           = "ERR_UNKNOWN_OPERATION"
	ReasonInvalidContext             = "ERR_INVALID_ACTION_CONTEXT"
	ReasonMonitorWouldDeny           = "MONITOR_WOULD_DENY"
	ReasonMonitorApprovalUnsupported = "MONITOR_APPROVAL_UNSUPPORTED"
	ReasonTrustRequired              = "POLICY_TRUST_REQUIRED"
	ReasonFingerprintMismatch        = "POLICY_FINGERPRINT_MISMATCH"
	ReasonArgumentConstraintFailed   = "POLICY_ARGUMENT_CONSTRAINT_FAILED"
	ReasonTrustStateInvalid          = "POLICY_TRUST_STATE_INVALID"
)

// ActionContext captures structured context for deterministic policy evaluation.
type ActionContext struct {
	SessionID         string         `json:"session_id"`
	ServerID          string         `json:"server_id"`
	ToolName          string         `json:"tool_name"`
	Operation         string         `json:"operation"`
	Capability        string         `json:"capability,omitempty"`
	PolicyVersion     string         `json:"policy_version,omitempty"`
	Args              map[string]any `json:"args,omitempty"`
	TrustState        string         `json:"trust_state,omitempty"`
	Fingerprint       string         `json:"tool_fingerprint,omitempty"`
	CatalogGeneration uint64         `json:"catalog_generation,omitempty"`
}

// Decision describes an explainable authorization result.
type Decision struct {
	Allowed            bool     `json:"allowed"`
	EffectiveEffect    string   `json:"effective_effect"`
	ConfiguredEffect   string   `json:"configured_effect"`
	ReasonCode         string   `json:"reason_code"`
	Explanation        string   `json:"explanation"`
	MatchedRules       []string `json:"matched_rules,omitempty"`
	FailedRules        []string `json:"failed_rules,omitempty"`
	PolicyVersion      string   `json:"policy_version"`
	Mode               string   `json:"mode"`
	MonitorNonBlocking bool     `json:"monitor_non_blocking,omitempty"`
	RequiresApproval   bool     `json:"requires_approval,omitempty"`
	TrustState         string   `json:"trust_state,omitempty"`
	Fingerprint        string   `json:"tool_fingerprint,omitempty"`
	// Simulated marks a non-executing simulation result. A simulated decision is never
	// a reusable runtime authorization token.
	Simulated bool `json:"simulated,omitempty"`
}

// Engine evaluates actions deterministically against compiled rules.
type Engine struct {
	mode          string
	policyVersion string
	policyDigest  string
	rules         []config.RuleConfig
	trustRequired bool
}

// NewEngine compiles a validated configuration into a deterministic policy evaluator.
func NewEngine(cfg *config.Config) (*Engine, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	sorted := make([]config.RuleConfig, len(cfg.Policy.Rules))
	copy(sorted, cfg.Policy.Rules)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Effect != sorted[j].Effect {
			return sorted[i].Effect < sorted[j].Effect
		}
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].ToolPattern < sorted[j].ToolPattern
	})
	rawCanon, err := json.Marshal(struct {
		Mode          string              `json:"mode"`
		PolicyVersion string              `json:"policy_version"`
		TrustRequired bool                `json:"trust_required"`
		Rules         []config.RuleConfig `json:"rules"`
	}{
		Mode:          cfg.Mode,
		PolicyVersion: cfg.PolicyVersion,
		TrustRequired: cfg.Trust.Required,
		Rules:         sorted,
	})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(rawCanon)
	return &Engine{
		mode:          cfg.Mode,
		policyVersion: cfg.PolicyVersion,
		policyDigest:  "sha256:" + hex.EncodeToString(sum[:]),
		rules:         sorted,
		trustRequired: cfg.Trust.Required,
	}, nil
}

// PolicyVersion returns the compiled policy identity.
func (e *Engine) PolicyVersion() string {
	if e == nil {
		return ""
	}
	return e.policyVersion
}

// PolicyDigest returns the deterministic SHA-256 digest over the compiled rules and mode.
func (e *Engine) PolicyDigest() string {
	if e == nil {
		return ""
	}
	return e.policyDigest
}

// Evaluate determines whether an ActionContext is authorized.
// Precedence: invalid context -> DENY; any matching DENY -> DENY;
// any matching REQUIRE_APPROVAL -> DENY (unsupported); any matching ALLOW -> ALLOW;
// else -> default DENY. Trust and fingerprint requirements only ever narrow matches.
func (e *Engine) Evaluate(act ActionContext) Decision {
	return e.evaluate(act, false)
}

// Simulate evaluates a synthetic action context without dispatching anything.
// The result is explicitly marked Simulated and must never be used as an
// authorization token for runtime dispatch.
func (e *Engine) Simulate(act ActionContext) Decision {
	return e.evaluate(act, true)
}

func (e *Engine) evaluate(act ActionContext, simulated bool) Decision {
	d := e.evaluateInner(act)
	d.Simulated = simulated
	if simulated {
		d.Explanation = "[SIMULATION — no action dispatched] " + d.Explanation
	}
	return d
}

func (e *Engine) evaluateInner(act ActionContext) Decision {
	if e == nil {
		return Decision{
			Allowed:          false,
			EffectiveEffect:  config.ActionDeny,
			ConfiguredEffect: config.ActionDeny,
			ReasonCode:       ReasonInvalidContext,
			Explanation:      "policy engine is not initialized; failing closed",
		}
	}
	if strings.TrimSpace(act.Operation) == "" {
		return e.finalize(false, config.ActionDeny, ReasonUnknownOperation, "missing operation; unknown operations are denied", nil, nil, act)
	}
	if strings.TrimSpace(act.ServerID) == "" || strings.TrimSpace(act.ToolName) == "" {
		return e.finalize(false, config.ActionDeny, ReasonInvalidContext, "server_id and tool_name are required", nil, nil, act)
	}
	if e.trustRequired && (act.TrustState == "" || act.TrustState == string(tooltrust.StateUnknown)) {
		return e.finalize(false, config.ActionDeny, ReasonTrustRequired,
			"trust.required is enabled and the tool has no verified TRUSTED binding", nil, nil, act)
	}
	switch tooltrust.State(act.TrustState) {
	case "", tooltrust.StateUnknown, tooltrust.StateDiscovered, tooltrust.StateTrusted,
		tooltrust.StateChanged, tooltrust.StateRevoked, tooltrust.StateUnavailable:
	default:
		return e.finalize(false, config.ActionDeny, ReasonTrustStateInvalid,
			fmt.Sprintf("unrecognized trust state %q; failing closed", act.TrustState), nil, nil, act)
	}

	var denyIDs, approvalIDs, allowIDs []string
	var failed []string
	firstFailure := ""
	recordFailure := func(ruleID, reason string) {
		failed = append(failed, ruleID+" ("+reason+")")
		if firstFailure == "" {
			firstFailure = reason
		}
	}

	for _, rule := range e.rules {
		matched, failure := ruleMatches(rule, act)
		if !matched {
			if failure != "" {
				recordFailure(rule.ID, failure)
			}
			continue
		}
		switch rule.Effect {
		case config.ActionDeny:
			denyIDs = append(denyIDs, rule.ID)
		case config.ActionRequireApproval:
			approvalIDs = append(approvalIDs, rule.ID)
		case config.ActionAllow:
			allowIDs = append(allowIDs, rule.ID)
		}
	}

	if len(denyIDs) > 0 {
		return e.finalize(false, config.ActionDeny, ReasonExplicitDeny,
			fmt.Sprintf("explicit deny rule(s) matched (%s); deny overrides allow", strings.Join(denyIDs, ", ")),
			denyIDs, failed, act)
	}
	if len(approvalIDs) > 0 {
		return e.finalize(false, config.ActionRequireApproval, ReasonApprovalRequired,
			fmt.Sprintf("rule(s) (%s) require explicit human approval and a verified single-use capability", strings.Join(approvalIDs, ", ")),
			approvalIDs, failed, act)
	}
	if len(allowIDs) > 0 {
		return e.finalize(true, config.ActionAllow, ReasonExplicitAllow,
			fmt.Sprintf("explicit allow rule(s) matched (%s) with no matching deny", strings.Join(allowIDs, ", ")),
			allowIDs, failed, act)
	}

	reason := ReasonDefaultDeny
	explanation := fmt.Sprintf("no matching allow rule for %s on server %s; default-deny applied", act.ToolName, act.ServerID)
	switch firstFailure {
	case ReasonTrustRequired:
		reason = ReasonTrustRequired
		explanation = fmt.Sprintf("no allow rule matched with a TRUSTED binding for %s on server %s; default-deny applied", act.ToolName, act.ServerID)
	case ReasonFingerprintMismatch:
		reason = ReasonFingerprintMismatch
		explanation = fmt.Sprintf("observed fingerprint does not match any configured tool_fingerprint for %s; default-deny applied", act.ToolName)
	}
	// Argument-constraint failures keep the historical POLICY_DEFAULT_DENY reason code for
	// contract stability; the specific per-rule failure is reported in FailedRules.

	return e.finalize(false, config.ActionDeny, reason, explanation, nil, failed, act)
}

func (e *Engine) finalize(allowed bool, configuredEffect, reasonCode, explanation string, matched, failed []string, act ActionContext) Decision {
	d := Decision{
		Allowed:          allowed,
		EffectiveEffect:  config.ActionDeny,
		ConfiguredEffect: configuredEffect,
		ReasonCode:       reasonCode,
		Explanation:      explanation,
		MatchedRules:     matched,
		FailedRules:      failed,
		PolicyVersion:    e.policyVersion,
		Mode:             e.mode,
		TrustState:       act.TrustState,
		Fingerprint:      act.Fingerprint,
	}
	if allowed {
		d.EffectiveEffect = config.ActionAllow
		return d
	}
	if configuredEffect == config.ActionRequireApproval {
		d.EffectiveEffect = config.ActionRequireApproval
		d.RequiresApproval = true
	}
	if e.mode == config.ModeMonitor {
		d.MonitorNonBlocking = true
		switch reasonCode {
		case ReasonApprovalRequired:
			d.ReasonCode = ReasonMonitorApprovalRequired
		case ReasonApprovalUnsupported:
			d.ReasonCode = ReasonMonitorApprovalUnsupported
		case ReasonExplicitDeny, ReasonDefaultDeny, ReasonTrustRequired,
			ReasonFingerprintMismatch, ReasonArgumentConstraintFailed, ReasonTrustStateInvalid:
			d.ReasonCode = ReasonMonitorWouldDeny
		}
		d.Explanation = "[MONITOR non-blocking] " + explanation
	}
	return d
}

// ruleMatches reports whether a rule matches and, on a partial match, the reason code
// explaining the most specific failed requirement.
func ruleMatches(rule config.RuleConfig, act ActionContext) (bool, string) {
	if !matchToken(rule.ServerID, act.ServerID) {
		return false, ""
	}
	if !matchToken(rule.Operation, act.Operation) {
		return false, ""
	}
	if rule.Capability != "" && !matchToken(rule.Capability, act.Capability) {
		return false, ""
	}
	if !matchPattern(rule.ToolPattern, act.ToolName) {
		return false, ""
	}
	if rule.RequireTrust {
		if act.TrustState != string(tooltrust.StateTrusted) {
			return false, ReasonTrustRequired
		}
		if rule.ToolFingerprint != "" && !strings.EqualFold(rule.ToolFingerprint, act.Fingerprint) {
			return false, ReasonFingerprintMismatch
		}
	}
	if rule.ArgConstraints != nil {
		if !matchArgs(rule.ArgConstraints, act.Args) {
			return false, ReasonArgumentConstraintFailed
		}
	}
	return true, ""
}

func matchToken(pattern, value string) bool {
	return pattern == "*" || pattern == value
}

func matchPattern(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(value, prefix)
	}
	return pattern == value
}

func matchArgs(c *config.ArgConstraints, args map[string]any) bool {
	for _, dk := range c.DeniedKeys {
		if _, exists := args[dk]; exists {
			return false
		}
	}
	for _, rk := range c.RequiredKeys {
		if _, exists := args[rk]; !exists {
			return false
		}
	}
	if len(c.PresentKeys) > 0 {
		anyPresent := false
		for _, pk := range c.PresentKeys {
			if _, exists := args[pk]; exists {
				anyPresent = true
				break
			}
		}
		if !anyPresent {
			return false
		}
	}
	if c.AllowedKeysOnly {
		allowed := make(map[string]struct{}, len(c.AllowedKeys))
		for _, k := range c.AllowedKeys {
			allowed[k] = struct{}{}
		}
		for k := range args {
			if _, ok := allowed[k]; !ok {
				return false
			}
		}
	}
	for key, want := range c.Exact {
		raw, ok := args[key]
		if !ok {
			return false
		}
		str, ok := raw.(string)
		if !ok || str != want {
			return false
		}
	}
	for key, prefixes := range c.Prefixes {
		raw, ok := args[key]
		if !ok {
			return false
		}
		str, ok := raw.(string)
		if !ok {
			return false
		}
		matchedPrefix := false
		for _, p := range prefixes {
			if strings.HasPrefix(str, p) {
				matchedPrefix = true
				break
			}
		}
		if !matchedPrefix {
			return false
		}
	}
	for key, subs := range c.Contains {
		raw, ok := args[key]
		if !ok {
			return false
		}
		str, ok := raw.(string)
		if !ok {
			return false
		}
		matchedSub := false
		for _, sub := range subs {
			if sub != "" && strings.Contains(str, sub) {
				matchedSub = true
				break
			}
		}
		if !matchedSub {
			return false
		}
	}
	for key, badSubs := range c.DeniedSubstrings {
		raw, ok := args[key]
		if !ok {
			continue
		}
		str, ok := raw.(string)
		if !ok {
			// A non-string value cannot be compared to substring denials; treat as no match
			// so a malformed argument never satisfies an allow rule.
			return false
		}
		for _, sub := range badSubs {
			if sub != "" && strings.Contains(str, sub) {
				return false
			}
		}
	}
	// Typed value constraints (enum, numeric range, string length) are conditional: they
	// constrain a value when the key is present. Presence requirements belong to
	// required_keys and to upstream schema validation, so constraints compose cleanly.
	for key, allowedVals := range c.Enums {
		raw, ok := args[key]
		if !ok {
			continue
		}
		str, ok := raw.(string)
		if !ok {
			return false
		}
		found := false
		for _, v := range allowedVals {
			if v == str {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for key, rng := range c.NumberRanges {
		raw, ok := args[key]
		if !ok {
			continue
		}
		num, ok := toFloat(raw)
		if !ok {
			return false
		}
		if rng.Min != nil && (math.IsNaN(num) || num < *rng.Min) {
			return false
		}
		if rng.Max != nil && (math.IsNaN(num) || num > *rng.Max) {
			return false
		}
	}
	for key, limits := range c.StringLengths {
		raw, ok := args[key]
		if !ok {
			continue
		}
		str, ok := raw.(string)
		if !ok {
			return false
		}
		n := utf8.RuneCountInString(str)
		if limits.Min != nil && n < *limits.Min {
			return false
		}
		if limits.Max != nil && n > *limits.Max {
			return false
		}
	}
	return true
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}
