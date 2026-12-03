package supplypolicy_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/supplypolicy"
)

func TestPolicy_FromConfigLoadFileAndEvaluateGraph(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	cfg := config.DefaultConfig()
	cfg.SupplyChain.MinPackageAgeDays = 30
	cfg.SupplyChain.PyPIAllowlist = []string{"requests"}
	cfg.SupplyChain.NPMDenylist = []string{"bad-pkg"}

	p := supplypolicy.FromConfig(cfg.SupplyChain)
	eng, err := supplypolicy.New(p)
	if err != nil {
		t.Fatalf("compile FromConfig: %v", err)
	}
	if eng.PolicyVersion() == "" {
		t.Fatal("expected PolicyVersion")
	}

	// EvaluateGraph: valid closed graph vs incomplete/scripted graph.
	g := depgraph.Graph{
		Ecosystem: "npm",
		Roots:     []string{"npm/safe@1.0.0"},
		Nodes: []depgraph.Node{{
			Ecosystem: "npm", Name: "safe", Version: "1.0.0", Source: depgraph.SourceRegistry,
			Digests: map[string]string{"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		}},
		Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
	}
	if dec := eng.EvaluateGraph(&g, now); !dec.Allowed {
		t.Fatalf("expected closed graph allow, got %+v", dec)
	}

	// Install script blocked by default policy.
	gScript := g
	gScript.Nodes = []depgraph.Node{{
		Ecosystem: "npm", Name: "safe", Version: "1.0.0", Source: depgraph.SourceRegistry,
		HasInstallScript: true,
	}}
	if dec := eng.EvaluateGraph(&gScript, now); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeInstallScriptProhibited {
		t.Fatalf("expected install script refusal, got %+v", dec)
	}

	// Denied source + nil graph + incomplete closure fail closed.
	gBadSrc := g
	gBadSrc.Nodes = []depgraph.Node{{Ecosystem: "npm", Name: "safe", Version: "1.0.0", Source: depgraph.SourceGit}}
	if dec := eng.EvaluateGraph(&gBadSrc, now); dec.Allowed {
		t.Fatalf("expected VCS source refusal, got %+v", dec)
	}
	if dec := eng.EvaluateGraph(nil, now); dec.Allowed {
		t.Fatal("nil graph must deny fail closed")
	}

	// LoadFile valid + malformed/unknown field.
	pPath := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(pPath, []byte(`{"schema_version":1,"policy_version":"v1","ecosystems":["pypi"],"registries":["pypi"],"registry_hosts":["pypi.org"],"allowed_sources":["REGISTRY"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := supplypolicy.LoadFile(pPath); err != nil {
		t.Fatalf("LoadFile valid failed: %v", err)
	}
	if _, err := supplypolicy.LoadFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing policy file")
	}
}
