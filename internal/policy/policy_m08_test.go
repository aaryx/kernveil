package policy

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/aaryx/kernveil/internal/config"
)

func TestPolicy_Mission08_VersionsDigestAndNumericBounds(t *testing.T) {
	cfg := config.DefaultConfig()
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if e.PolicyVersion() == "" || e.PolicyDigest() == "" {
		t.Fatalf("unexpected version/digest: %q %q", e.PolicyVersion(), e.PolicyDigest())
	}

	min := 1.0
	max := 10.0
	ac := &config.ArgConstraints{
		NumberRanges: map[string]config.NumericRange{
			"n": {Min: &min, Max: &max},
		},
	}
	for _, good := range []any{float32(5.5), int(3), int64(10), json.Number("7.25")} {
		if !matchArgs(ac, map[string]any{"n": good}) {
			t.Fatalf("expected matchArgs true for %T(%v)", good, good)
		}
	}
	for _, bad := range []any{"not-num", json.Number("invalid"), math.NaN(), float64(0.5), float64(10.5), true} {
		if matchArgs(ac, map[string]any{"n": bad}) {
			t.Fatalf("expected matchArgs false for %T(%v)", bad, bad)
		}
	}
}
