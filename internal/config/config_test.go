package config_test

import (
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/config"
)

func TestParseBytes_ValidDefault(t *testing.T) {
	raw := []byte(`{
		"schema_version": 1,
		"mode": "GATEWAY",
		"policy_version": "v1",
		"audit": {"path": "audit.jsonl", "mandatory": true},
		"gateway": {
			"server_id": "srv",
			"max_message_bytes": 65536,
			"max_json_depth": 16,
			"max_in_flight_requests": 4,
			"request_timeout_ms": 5000,
			"shutdown_grace_ms": 1000,
			"allowed_protocol_versions": ["2026-07-28"]
		},
		"policy": {"default_action": "DENY", "rules": []},
		"supply_chain": {"min_package_age_days": 90, "http_timeout_ms": 5000, "max_response_bytes": 65536}
	}`)
	cfg, err := config.ParseBytes(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Mode != config.ModeGateway {
		t.Fatalf("got mode %q, want GATEWAY", cfg.Mode)
	}
}

func TestParseBytes_NegativeCases(t *testing.T) {
	base := func(override string) []byte {
		return []byte(override)
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "unknown_field",
			raw:  base(`{"schema_version":1,"mode":"GATEWAY","unknown_flag":true}`),
		},
		{
			name: "duplicate_key",
			raw:  base(`{"schema_version":1,"schema_version":1,"mode":"GATEWAY"}`),
		},
		{
			name: "confined_mode_rejected",
			raw:  base(`{"schema_version":1,"mode":"CONFINED","policy_version":"v1","audit":{"path":"a.jsonl","mandatory":true},"gateway":{"server_id":"s","max_message_bytes":4096,"max_json_depth":8,"max_in_flight_requests":1,"request_timeout_ms":1000,"shutdown_grace_ms":500,"allowed_protocol_versions":["2026-07-28"]},"policy":{"default_action":"DENY","rules":[]},"supply_chain":{"min_package_age_days":90,"http_timeout_ms":1000,"max_response_bytes":4096}}`),
		},
		{
			name: "default_allow_rejected",
			raw:  base(`{"schema_version":1,"mode":"GATEWAY","policy_version":"v1","audit":{"path":"a.jsonl","mandatory":true},"gateway":{"server_id":"s","max_message_bytes":4096,"max_json_depth":8,"max_in_flight_requests":1,"request_timeout_ms":1000,"shutdown_grace_ms":500,"allowed_protocol_versions":["2026-07-28"]},"policy":{"default_action":"ALLOW","rules":[]},"supply_chain":{"min_package_age_days":90,"http_timeout_ms":1000,"max_response_bytes":4096}}`),
		},
		{
			name: "trailing_tokens_rejected",
			raw:  base(`{"schema_version":1,"mode":"GATEWAY","policy_version":"v1","audit":{"path":"a.jsonl","mandatory":true},"gateway":{"server_id":"s","max_message_bytes":4096,"max_json_depth":8,"max_in_flight_requests":1,"request_timeout_ms":1000,"shutdown_grace_ms":500,"allowed_protocol_versions":["2026-07-28"]},"policy":{"default_action":"DENY","rules":[]},"supply_chain":{"min_package_age_days":90,"http_timeout_ms":1000,"max_response_bytes":4096}}{}`),
		},
		{
			name: "invalid_utf8",
			raw:  []byte{0xff, 0xfe, 0x7b, 0x7d},
		},
		{
			name: "oversized_empty",
			raw:  []byte(strings.Repeat(" ", 10)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.ParseBytes(tc.raw); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func FuzzParseBytes(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":1,"mode":"GATEWAY"}`))
	f.Add([]byte(`{"schema_version":1,"schema_version":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := config.ParseBytes(data)
		if err == nil {
			if cfg.Policy.DefaultAction != config.ActionDeny {
				t.Fatalf("non-deny default_action accepted: %q", cfg.Policy.DefaultAction)
			}
			if cfg.Mode == config.ModeConfined {
				t.Fatalf("unsupported CONFINED mode accepted")
			}
		}
	})
}
