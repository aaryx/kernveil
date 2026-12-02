package config_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/config"
)

func validJSON(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(config.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseBytes_RejectsMalformedConfigurations(t *testing.T) {
	valid := string(validJSON(t))
	cases := map[string]string{
		"empty":            "",
		"duplicate key":    strings.Replace(valid, `"mode":"GATEWAY"`, `"mode":"GATEWAY","mode":"MONITOR"`, 1),
		"unknown field":    strings.Replace(valid, `"schema_version":1`, `"schema_version":1,"bogus":true`, 1),
		"trailing data":    valid + `{}`,
		"invalid json":     `{`,
		"unsupported mode": strings.Replace(valid, `"mode":"GATEWAY"`, `"mode":"CONFINED"`, 1),
		"oversized":        `{"schema_version":1,"pad":"` + strings.Repeat("x", config.MaxConfigBytes) + `"}`,
	}
	for name, body := range cases {
		if _, err := config.ParseBytes([]byte(body)); err == nil {
			t.Fatalf("%s: expected parse error", name)
		}
	}
}

func TestParseBytes_AcceptsValidConfig(t *testing.T) {
	cfg, err := config.ParseBytes(validJSON(t))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.Catalog.MaxTools == 0 || cfg.Trust.Path == "" {
		t.Fatalf("defaults not applied after parse: %+v", cfg)
	}
}

func TestLoadFile_Branches(t *testing.T) {
	if _, err := config.LoadFile(""); err == nil {
		t.Fatal("expected empty path rejection")
	}
	if _, err := config.LoadFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected missing file error")
	}
	dir := t.TempDir()
	if _, err := config.LoadFile(dir); err == nil {
		t.Fatal("expected directory rejection")
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, validJSON(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFile(path); err != nil {
		t.Fatalf("valid config file rejected: %v", err)
	}

	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, config.MaxConfigBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFile(big); err == nil {
		t.Fatal("expected oversized config rejection")
	}
}

func TestValidateJSONStrict_Bounds(t *testing.T) {
	if err := config.ValidateJSONStrict([]byte(`{"a":{"b":{"c":1}}}`), 1); err == nil {
		t.Fatal("expected depth rejection")
	}
	if err := config.ValidateJSONStrict([]byte(`[1,2,3]`), 8); err != nil {
		t.Fatalf("arrays should validate: %v", err)
	}
	if err := config.ValidateJSONStrict([]byte(`{"a":1`), 8); err == nil {
		t.Fatal("expected truncated JSON rejection")
	}
	if err := config.ValidateJSONStrict([]byte{0xff}, 8); err == nil {
		t.Fatal("expected invalid UTF-8 rejection")
	}
}
