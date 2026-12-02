// Package config loads, strictly validates, and defaults KERNVEIL JSON configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	CurrentSchemaVersion = 1
	MaxConfigBytes       = 1 << 20 // 1 MiB

	ModeGateway  = "GATEWAY"
	ModeMonitor  = "MONITOR"
	ModeConfined = "CONFINED"

	ActionAllow           = "ALLOW"
	ActionDeny            = "DENY"
	ActionRequireApproval = "REQUIRE_APPROVAL"
)

var supportedProtocolVersions = []string{
	"2026-07-28",
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
}

// Config defines the complete typed configuration for KERNVEIL.
type Config struct {
	SchemaVersion    int                    `json:"schema_version"`
	Mode             string                 `json:"mode"`
	PolicyVersion    string                 `json:"policy_version"`
	Audit            AuditConfig            `json:"audit"`
	Gateway          GatewayConfig          `json:"gateway"`
	Execution        ExecutionConfig        `json:"execution"`
	Policy           PolicyConfig           `json:"policy"`
	SupplyChain      SupplyChainConfig      `json:"supply_chain"`
	Catalog          CatalogConfig          `json:"catalog"`
	Trust            TrustConfig            `json:"trust"`
	SchemaValidation SchemaValidationConfig `json:"schema_validation"`
}

// CatalogConfig bounds tool catalog discovery and retention.
type CatalogConfig struct {
	MaxTools            int   `json:"max_tools"`
	MaxSchemaBytes      int   `json:"max_schema_bytes"`
	MaxDescriptionBytes int   `json:"max_description_bytes"`
	MaxTotalBytes       int64 `json:"max_total_bytes"`
	MaxPages            int   `json:"max_pages"`
}

// TrustConfig locates the durable tool trust store.
type TrustConfig struct {
	Path string `json:"path"`
	// Required makes trust gating mandatory for every tool call, independent of
	// individual rule requirements. It can only tighten authorization.
	Required bool `json:"required"`
}

// SchemaValidationConfig controls bounded argument schema validation.
type SchemaValidationConfig struct {
	Disable        bool `json:"disable"`
	MaxSchemaBytes int  `json:"max_schema_bytes"`
	MaxDepth       int  `json:"max_depth"`
}

// SchemaValidationEnabled reports whether argument schema validation is active.
func (c *Config) SchemaValidationEnabled() bool {
	return c != nil && !c.SchemaValidation.Disable
}

// AuditConfig configures durable audit persistence and redaction.
type AuditConfig struct {
	Path       string   `json:"path"`
	Mandatory  bool     `json:"mandatory"`
	RedactKeys []string `json:"redact_keys,omitempty"`
}

// GatewayConfig configures MCP protocol bounds and mediation limits.
type GatewayConfig struct {
	ServerID                string   `json:"server_id"`
	MaxMessageBytes         int      `json:"max_message_bytes"`
	MaxJSONDepth            int      `json:"max_json_depth"`
	MaxInFlightRequests     int      `json:"max_in_flight_requests"`
	RequestTimeoutMS        int      `json:"request_timeout_ms"`
	ShutdownGraceMS         int      `json:"shutdown_grace_ms"`
	AllowedProtocolVersions []string `json:"allowed_protocol_versions"`
	AllowedServerMethods    []string `json:"allowed_server_methods,omitempty"`
	FailOnToolSchemaDrift   bool     `json:"fail_on_tool_schema_drift"`
}

// ExecutionConfig configures upstream subprocess environment and cwd rules.
type ExecutionConfig struct {
	AllowedEnv []string `json:"allowed_env,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
}

// PolicyConfig defines deterministic authorization rules.
type PolicyConfig struct {
	DefaultAction string       `json:"default_action"`
	Rules         []RuleConfig `json:"rules"`
}

// RuleConfig represents one typed authorization rule.
type RuleConfig struct {
	ID             string          `json:"id"`
	Effect         string          `json:"effect"`
	ServerID       string          `json:"server_id"`
	ToolPattern    string          `json:"tool_pattern"`
	Operation      string          `json:"operation"`
	Capability     string          `json:"capability,omitempty"`
	Description    string          `json:"description,omitempty"`
	ArgConstraints *ArgConstraints `json:"arg_constraints,omitempty"`
	// RequireTrust makes the rule match only when the resolved tool trust state is
	// exactly TRUSTED for the observed fingerprint.
	RequireTrust bool `json:"require_trust,omitempty"`
	// ToolFingerprint binds the rule to an expected versioned tool fingerprint.
	ToolFingerprint string `json:"tool_fingerprint,omitempty"`
}

// NumericRange bounds a numeric argument value inclusively.
type NumericRange struct {
	Min *float64 `json:"min,omitempty"`
	Max *float64 `json:"max,omitempty"`
}

// LengthRange bounds a string argument length in runes.
type LengthRange struct {
	Min *int `json:"min,omitempty"`
	Max *int `json:"max,omitempty"`
}

// ArgConstraints restricts or matches structured arguments on tool calls.
// A rule whose argument constraints do not match simply does not match; it never
// widens authorization. Incomparable argument values are treated as non-matches.
type ArgConstraints struct {
	AllowedKeysOnly  bool                    `json:"allowed_keys_only,omitempty"`
	AllowedKeys      []string                `json:"allowed_keys,omitempty"`
	PresentKeys      []string                `json:"present_keys,omitempty"`
	RequiredKeys     []string                `json:"required_keys,omitempty"`
	Exact            map[string]string       `json:"exact,omitempty"`
	Prefixes         map[string][]string     `json:"prefixes,omitempty"`
	Contains         map[string][]string     `json:"contains,omitempty"`
	DeniedKeys       []string                `json:"denied_keys,omitempty"`
	DeniedSubstrings map[string][]string     `json:"denied_substrings,omitempty"`
	Enums            map[string][]string     `json:"enums,omitempty"`
	NumberRanges     map[string]NumericRange `json:"number_ranges,omitempty"`
	StringLengths    map[string]LengthRange  `json:"string_lengths,omitempty"`
}

// SupplyChainConfig configures the PyPI/npm metadata gatekeeper.
// MinPackageAgeDays applies to the package's first known release; MinVersionAgeDays
// applies to the specific resolved version. The two concepts are distinct and are
// reported with distinct reason codes.
type SupplyChainConfig struct {
	MinPackageAgeDays int      `json:"min_package_age_days"`
	MinVersionAgeDays int      `json:"min_version_age_days,omitempty"`
	HTTPTimeoutMS     int      `json:"http_timeout_ms"`
	MaxResponseBytes  int      `json:"max_response_bytes"`
	PyPIAllowlist     []string `json:"pypi_allowlist,omitempty"`
	PyPIDenylist      []string `json:"pypi_denylist,omitempty"`
	NPMAllowlist      []string `json:"npm_allowlist,omitempty"`
	NPMDenylist       []string `json:"npm_denylist,omitempty"`
}

// DefaultConfig returns a secure-by-default GATEWAY configuration.
func DefaultConfig() *Config {
	return &Config{
		SchemaVersion: CurrentSchemaVersion,
		Mode:          ModeGateway,
		PolicyVersion: "2026-11-29.v1",
		Audit: AuditConfig{
			Path:      ".kernveil-audit/audit.jsonl",
			Mandatory: true,
			RedactKeys: []string{
				"token", "secret", "password", "passwd",
				"authorization", "cookie", "api_key", "apikey", "private_key",
			},
		},
		Gateway: GatewayConfig{
			ServerID:                "default-mcp",
			MaxMessageBytes:         1 << 20, // 1 MiB
			MaxJSONDepth:            32,
			MaxInFlightRequests:     16,
			RequestTimeoutMS:        30000,
			ShutdownGraceMS:         3000,
			AllowedProtocolVersions: append([]string(nil), supportedProtocolVersions...),
			FailOnToolSchemaDrift:   true,
		},
		Execution: ExecutionConfig{
			AllowedEnv: []string{"PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG", "SYSTEMROOT", "WINDIR"},
		},
		Policy: PolicyConfig{
			DefaultAction: ActionDeny,
			Rules:         []RuleConfig{},
		},
		SupplyChain: SupplyChainConfig{
			MinPackageAgeDays: 90,
			MinVersionAgeDays: 0,
			HTTPTimeoutMS:     10000,
			MaxResponseBytes:  4 << 20, // 4 MiB
		},
		Catalog: CatalogConfig{
			MaxTools:            512,
			MaxSchemaBytes:      64 << 10,
			MaxDescriptionBytes: 8 << 10,
			MaxTotalBytes:       8 << 20,
			MaxPages:            16,
		},
		Trust: TrustConfig{
			Path:     ".kernveil/trust.json",
			Required: false,
		},
		SchemaValidation: SchemaValidationConfig{
			MaxSchemaBytes: 64 << 10,
			MaxDepth:       24,
		},
	}
}

// ApplyDefaults fills omitted Mission 01 bounds with secure defaults.
// It never weakens an explicitly configured value.
func (c *Config) ApplyDefaults() {
	if c == nil {
		return
	}
	d := DefaultConfig()
	// Only unset (zero) values are defaulted; explicitly invalid negative values remain
	// invalid so configuration mistakes cannot be silently reinterpreted.
	if c.Catalog.MaxTools == 0 {
		c.Catalog.MaxTools = d.Catalog.MaxTools
	}
	if c.Catalog.MaxSchemaBytes == 0 {
		c.Catalog.MaxSchemaBytes = d.Catalog.MaxSchemaBytes
	}
	if c.Catalog.MaxDescriptionBytes == 0 {
		c.Catalog.MaxDescriptionBytes = d.Catalog.MaxDescriptionBytes
	}
	if c.Catalog.MaxTotalBytes == 0 {
		c.Catalog.MaxTotalBytes = d.Catalog.MaxTotalBytes
	}
	if c.Catalog.MaxPages == 0 {
		c.Catalog.MaxPages = d.Catalog.MaxPages
	}
	if c.SchemaValidation.MaxSchemaBytes == 0 {
		c.SchemaValidation.MaxSchemaBytes = d.SchemaValidation.MaxSchemaBytes
	}
	if c.SchemaValidation.MaxDepth == 0 {
		c.SchemaValidation.MaxDepth = d.SchemaValidation.MaxDepth
	}
	if c.Trust.Path == "" {
		c.Trust.Path = d.Trust.Path
	}
}

// LoadFile reads and strictly validates a JSON configuration file.
func LoadFile(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat config: %w", err)
	}
	if info.IsDir() {
		return nil, errors.New("config path points to a directory")
	}
	if info.Size() > MaxConfigBytes {
		return nil, fmt.Errorf("config exceeds max size (%d bytes)", MaxConfigBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return ParseBytes(data)
}

// ParseBytes strictly parses and validates configuration JSON bytes.
func ParseBytes(data []byte) (*Config, error) {
	if len(data) == 0 {
		return nil, errors.New("empty configuration")
	}
	if len(data) > MaxConfigBytes {
		return nil, fmt.Errorf("configuration exceeds max size (%d bytes)", MaxConfigBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("configuration must be valid UTF-8")
	}
	if err := ValidateJSONStrict(data, 64); err != nil {
		return nil, fmt.Errorf("strict json validation failed: %w", err)
	}

	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("trailing configuration data: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate enforces all security and bounded-resource invariants on Config.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil configuration")
	}
	c.ApplyDefaults()
	if c.SchemaVersion != CurrentSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d (expected %d)", c.SchemaVersion, CurrentSchemaVersion)
	}
	switch c.Mode {
	case ModeGateway:
	case ModeMonitor:
	case ModeConfined:
		return errors.New("CONFINED mode is not implemented in Mission 00 (Linux kernel isolation awaits Mission 03)")
	default:
		return fmt.Errorf("unsupported operating mode %q", c.Mode)
	}
	if strings.TrimSpace(c.PolicyVersion) == "" {
		return errors.New("policy_version is required")
	}
	if strings.TrimSpace(c.Audit.Path) == "" {
		return errors.New("audit.path is required")
	}
	if c.Mode == ModeGateway && !c.Audit.Mandatory {
		return errors.New("audit.mandatory must be true in GATEWAY mode")
	}
	if strings.TrimSpace(c.Gateway.ServerID) == "" {
		return errors.New("gateway.server_id is required")
	}
	if c.Gateway.MaxMessageBytes < 1024 || c.Gateway.MaxMessageBytes > (16<<20) {
		return fmt.Errorf("gateway.max_message_bytes out of bounds [1024, 16777216]: %d", c.Gateway.MaxMessageBytes)
	}
	if c.Gateway.MaxJSONDepth < 4 || c.Gateway.MaxJSONDepth > 128 {
		return fmt.Errorf("gateway.max_json_depth out of bounds [4, 128]: %d", c.Gateway.MaxJSONDepth)
	}
	if c.Gateway.MaxInFlightRequests < 1 || c.Gateway.MaxInFlightRequests > 1024 {
		return fmt.Errorf("gateway.max_in_flight_requests out of bounds [1, 1024]: %d", c.Gateway.MaxInFlightRequests)
	}
	if c.Gateway.RequestTimeoutMS < 100 || c.Gateway.RequestTimeoutMS > 600000 {
		return fmt.Errorf("gateway.request_timeout_ms out of bounds [100, 600000]: %d", c.Gateway.RequestTimeoutMS)
	}
	if c.Gateway.ShutdownGraceMS < 100 || c.Gateway.ShutdownGraceMS > 60000 {
		return fmt.Errorf("gateway.shutdown_grace_ms out of bounds [100, 60000]: %d", c.Gateway.ShutdownGraceMS)
	}
	if len(c.Gateway.AllowedProtocolVersions) == 0 {
		return errors.New("gateway.allowed_protocol_versions must not be empty")
	}
	for _, pv := range c.Gateway.AllowedProtocolVersions {
		if strings.TrimSpace(pv) == "" {
			return errors.New("gateway.allowed_protocol_versions contains empty version")
		}
	}
	if c.Policy.DefaultAction != ActionDeny {
		return fmt.Errorf("policy.default_action must be %q (got %q)", ActionDeny, c.Policy.DefaultAction)
	}
	seenIDs := make(map[string]struct{}, len(c.Policy.Rules))
	for i, r := range c.Policy.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("policy.rules[%d].id is required", i)
		}
		if _, dup := seenIDs[r.ID]; dup {
			return fmt.Errorf("duplicate policy rule id %q", r.ID)
		}
		seenIDs[r.ID] = struct{}{}
		switch r.Effect {
		case ActionAllow, ActionDeny, ActionRequireApproval:
		default:
			return fmt.Errorf("policy.rules[%d] invalid effect %q", i, r.Effect)
		}
		if strings.TrimSpace(r.ServerID) == "" {
			return fmt.Errorf("policy.rules[%d].server_id is required", i)
		}
		if strings.TrimSpace(r.ToolPattern) == "" {
			return fmt.Errorf("policy.rules[%d].tool_pattern is required", i)
		}
		if strings.TrimSpace(r.Operation) == "" {
			return fmt.Errorf("policy.rules[%d].operation is required", i)
		}
	}
	if c.SupplyChain.MinPackageAgeDays < 0 || c.SupplyChain.MinPackageAgeDays > 3650 {
		return fmt.Errorf("supply_chain.min_package_age_days out of bounds [0, 3650]: %d", c.SupplyChain.MinPackageAgeDays)
	}
	if c.SupplyChain.MinVersionAgeDays < 0 || c.SupplyChain.MinVersionAgeDays > 3650 {
		return fmt.Errorf("supply_chain.min_version_age_days out of bounds [0, 3650]: %d", c.SupplyChain.MinVersionAgeDays)
	}
	if c.Catalog.MaxTools < 1 || c.Catalog.MaxTools > 100000 {
		return fmt.Errorf("catalog.max_tools out of bounds [1, 100000]: %d", c.Catalog.MaxTools)
	}
	if c.Catalog.MaxSchemaBytes < 1024 || c.Catalog.MaxSchemaBytes > (4<<20) {
		return fmt.Errorf("catalog.max_schema_bytes out of bounds [1024, 4194304]: %d", c.Catalog.MaxSchemaBytes)
	}
	if c.Catalog.MaxDescriptionBytes < 0 || c.Catalog.MaxDescriptionBytes > (1<<20) {
		return fmt.Errorf("catalog.max_description_bytes out of bounds [0, 1048576]: %d", c.Catalog.MaxDescriptionBytes)
	}
	if c.Catalog.MaxTotalBytes < 1024 || c.Catalog.MaxTotalBytes > (256<<20) {
		return fmt.Errorf("catalog.max_total_bytes out of bounds [1024, 268435456]: %d", c.Catalog.MaxTotalBytes)
	}
	if c.Catalog.MaxPages < 1 || c.Catalog.MaxPages > 256 {
		return fmt.Errorf("catalog.max_pages out of bounds [1, 256]: %d", c.Catalog.MaxPages)
	}
	if strings.TrimSpace(c.Trust.Path) == "" {
		return errors.New("trust.path is required")
	}
	if c.SchemaValidation.MaxSchemaBytes < 1024 || c.SchemaValidation.MaxSchemaBytes > (4<<20) {
		return fmt.Errorf("schema_validation.max_schema_bytes out of bounds [1024, 4194304]: %d", c.SchemaValidation.MaxSchemaBytes)
	}
	if c.SchemaValidation.MaxDepth < 4 || c.SchemaValidation.MaxDepth > 64 {
		return fmt.Errorf("schema_validation.max_depth out of bounds [4, 64]: %d", c.SchemaValidation.MaxDepth)
	}
	if err := c.validateRuleSemantics(); err != nil {
		return err
	}
	if c.SupplyChain.HTTPTimeoutMS < 100 || c.SupplyChain.HTTPTimeoutMS > 120000 {
		return fmt.Errorf("supply_chain.http_timeout_ms out of bounds [100, 120000]: %d", c.SupplyChain.HTTPTimeoutMS)
	}
	if c.SupplyChain.MaxResponseBytes < 1024 || c.SupplyChain.MaxResponseBytes > (32<<20) {
		return fmt.Errorf("supply_chain.max_response_bytes out of bounds [1024, 33554432]: %d", c.SupplyChain.MaxResponseBytes)
	}
	return nil
}

// ValidateJSONStrict rejects malformed JSON, duplicate keys at any object nesting level,
// excessive depth, and trailing JSON tokens.
func ValidateJSONStrict(data []byte, maxDepth int) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := validateValue(dec, 0, maxDepth); err != nil {
		return err
	}
	return ensureEOF(dec)
}

func validateValue(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return fmt.Errorf("json nesting depth exceeds maximum (%d)", maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected string object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate json key %q", key)
			}
			seen[key] = struct{}{}
			if err := validateValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return errors.New("expected closing '}'")
		}
	case '[':
		for dec.More() {
			if err := validateValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return errors.New("expected closing ']'")
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}

func ensureEOF(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing token %v", tok)
}
