package depgraph_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/kernveil/kernveil/internal/depgraph"
)

const npmLockV3 = `{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "app", "version": "1.0.0", "dependencies": {"a": "^1.0.0", "b": "^2.0.0"}},
    "node_modules/a": {
      "version": "1.2.3",
      "resolved": "https://registry.npmjs.org/a/-/a-1.2.3.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
      "dependencies": {"c": "^3.0.0", "b": "^2.0.0"}
    },
    "node_modules/b": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/b/-/b-2.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
      "dependencies": {"a": "^1.0.0"},
      "hasInstallScript": true
    },
    "node_modules/c": {
      "version": "3.1.0",
      "resolved": "https://registry.npmjs.org/c/-/c-3.1.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    },
    "node_modules/a/node_modules/c": {
      "version": "3.0.5",
      "resolved": "https://registry.npmjs.org/c/-/c-3.0.5.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    }
  }
}`

func TestParseNPMLockV3(t *testing.T) {
	g, err := depgraph.ParseNPMLockfile([]byte(npmLockV3), depgraph.DefaultLimits())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if g.Format != "npm-package-lock-v3" || len(g.Nodes) != 4 {
		t.Fatalf("unexpected graph: format=%s nodes=%d", g.Format, len(g.Nodes))
	}
	if !g.Completeness.ClosureEstablished || !g.Completeness.PinnedSet {
		t.Fatalf("expected complete pinned graph: %+v", g.Completeness)
	}
	if len(g.Roots) != 2 {
		t.Fatalf("expected 2 root dependencies, got %v", g.Roots)
	}
	// Nested resolution: a -> its own nested c@3.0.5, root c@3.1.0 stays separate.
	var nested, rootC bool
	for _, e := range g.Edges {
		if e.From == "npm/a@1.2.3" && e.To == "npm/c@3.0.5" {
			nested = true
		}
		if e.From == "npm/b@2.0.0" && e.To == "npm/a@1.2.3" {
			rootC = true
		}
	}
	if !nested || !rootC {
		t.Fatalf("npm resolution incorrect: edges=%+v", g.Edges)
	}
	// a -> b -> a is a cycle and must be counted without hanging.
	if g.Cycles != 1 {
		t.Fatalf("expected 1 detected cycle, got %d", g.Cycles)
	}
	if g.MaxDepth < 2 {
		t.Fatalf("expected depth >= 2, got %d", g.MaxDepth)
	}
	digest, err := g.Digest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("graph digest: %q %v", digest, err)
	}
}

func TestParseNPMLockRejectsMalformedAndUnsupported(t *testing.T) {
	if _, err := depgraph.ParseNPMLockfile([]byte("{"), depgraph.DefaultLimits()); err == nil {
		t.Fatal("expected malformed JSON rejection")
	}
	if _, err := depgraph.ParseNPMLockfile([]byte(`{"lockfileVersion":99,"packages":{}}`), depgraph.DefaultLimits()); !errors.Is(err, depgraph.ErrUnsupportedFormat) {
		t.Fatalf("expected unsupported lockfile version, got %v", err)
	}
	dup := `{"lockfileVersion":3,"lockfileVersion":2,"packages":{"":{}}}`
	if _, err := depgraph.ParseNPMLockfile([]byte(dup), depgraph.DefaultLimits()); err == nil {
		t.Fatal("expected duplicate-key rejection")
	}
	tooBig := depgraph.Limits{MaxNodes: 1, MaxEdges: 10, MaxDepth: 4, MaxBytes: 1 << 20}
	if _, err := depgraph.ParseNPMLockfile([]byte(npmLockV3), tooBig); !errors.Is(err, depgraph.ErrGraphTooLarge) {
		t.Fatalf("expected node bound enforcement, got %v", err)
	}
	deep := depgraph.Limits{MaxNodes: 100, MaxEdges: 100, MaxDepth: 1, MaxBytes: 1 << 20}
	if _, err := depgraph.ParseNPMLockfile([]byte(npmLockV3), deep); !errors.Is(err, depgraph.ErrDepthExceeded) {
		t.Fatalf("expected depth bound enforcement, got %v", err)
	}
}

func TestMissingRuntimeDependencyMakesGraphIncomplete(t *testing.T) {
	lock := `{
      "lockfileVersion": 3,
      "packages": {
        "": {"name": "app", "dependencies": {"a": "^1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "dependencies": {"missing": "^1"}}
      }
    }`
	g, err := depgraph.ParseNPMLockfile([]byte(lock), depgraph.DefaultLimits())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if g.Completeness.ClosureEstablished {
		t.Fatal("missing runtime dependency must make the closure incomplete")
	}
	if g.Completeness.Reason != "LOCKFILE_EDGE_UNRESOLVED" || len(g.Completeness.Missing) == 0 {
		t.Fatalf("expected unresolved edge evidence, got %+v", g.Completeness)
	}
}

func TestLockV1Parsing(t *testing.T) {
	lock := `{
      "name": "app", "version": "1.0.0", "lockfileVersion": 1,
      "dependencies": {
        "a": {
          "version": "1.0.0",
          "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
          "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
          "requires": {"b": "^2"},
          "dependencies": {"b": {"version": "2.1.0", "resolved": "https://registry.npmjs.org/b/-/b-2.1.0.tgz", "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}
        }
      }
    }`
	g, err := depgraph.ParseNPMLockfile([]byte(lock), depgraph.DefaultLimits())
	if err != nil {
		t.Fatalf("parse v1: %v", err)
	}
	if g.Format != "npm-package-lock-v1" || len(g.Nodes) != 2 || len(g.Edges) != 1 {
		t.Fatalf("unexpected v1 graph: %+v", g)
	}
	if g.Edges[0].From != "npm/a@1.0.0" || g.Edges[0].To != "npm/b@2.1.0" {
		t.Fatalf("unexpected v1 edge: %+v", g.Edges[0])
	}
}

func TestParsePythonRequirementsHashes(t *testing.T) {
	data := `# pinned set
requests==2.31.0 \
  --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --hash=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
flask==2.0.1 --hash=sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
`
	g, err := depgraph.ParsePythonRequirements([]byte(data), depgraph.DefaultLimits())
	if err != nil {
		t.Fatalf("parse requirements: %v", err)
	}
	if len(g.Nodes) != 2 || !g.Completeness.PinnedSet {
		t.Fatalf("unexpected graph: %+v", g)
	}
	if g.Completeness.ClosureEstablished {
		t.Fatal("requirements file must never claim an established closure")
	}
	if g.Completeness.Reason != "REQUIREMENTS_FILE_HAS_NO_EDGE_INFORMATION" {
		t.Fatalf("unexpected reason %q", g.Completeness.Reason)
	}
	if len(g.Nodes[0].Digests) != 1 {
		t.Fatalf("expected accepted hash, got %+v", g.Nodes[0])
	}
}

func TestPythonRequirementsRejectRangesAndMissingHashes(t *testing.T) {
	g, err := depgraph.ParsePythonRequirements([]byte("requests>=2.0\nflask==2.0.1\n"), depgraph.DefaultLimits())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if g.Completeness.PinnedSet {
		t.Fatal("range or unhashed requirement must not be a pinned set")
	}
	if len(g.Completeness.Missing) == 0 {
		t.Fatal("expected bounded missing evidence")
	}
	if _, err := depgraph.ParsePythonRequirements([]byte("a==1.0 --hash=md5:deadbeef\n"), depgraph.DefaultLimits()); err == nil {
		t.Fatal("expected unsupported hash algorithm rejection")
	}
	if _, err := depgraph.ParsePythonRequirements([]byte("-r other.txt\n"), depgraph.DefaultLimits()); err != nil {
		t.Fatalf("included file should be bounded evidence, not a hard error: %v", err)
	}
}

func TestValidateRejectsConflictingIdentity(t *testing.T) {
	g := depgraph.Graph{
		Ecosystem: "npm",
		Nodes: []depgraph.Node{
			{Ecosystem: "npm", Name: "a", Version: "1.0.0", Integrity: "sha512-x", Digests: map[string]string{"sha512": "aa"}},
			{Ecosystem: "npm", Name: "a", Version: "1.0.0", Integrity: "sha512-y", Digests: map[string]string{"sha512": "bb"}},
		},
	}
	if err := g.Validate(depgraph.DefaultLimits()); !errors.Is(err, depgraph.ErrIdentityConflict) {
		t.Fatalf("expected identity conflict, got %v", err)
	}
	g.Nodes = g.Nodes[:1]
	g.Edges = []depgraph.Edge{{From: g.Nodes[0].ID(), To: "npm/missing@1.0.0"}}
	if err := g.Validate(depgraph.DefaultLimits()); err == nil || !strings.Contains(err.Error(), "edge target") {
		t.Fatalf("expected dangling edge rejection, got %v", err)
	}
}

func FuzzParseNPMLockfile(f *testing.F) {
	f.Add([]byte(npmLockV3))
	f.Add([]byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"}},"node_modules/a":{"version":"1.0.0"}}}`))
	f.Add([]byte(`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0"}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = depgraph.ParseNPMLockfile(data, depgraph.Limits{MaxNodes: 64, MaxEdges: 256, MaxDepth: 8, MaxBytes: 1 << 20})
	})
}

func FuzzParsePythonRequirements(f *testing.F) {
	f.Add([]byte("requests==2.31.0 --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"))
	f.Add([]byte("--index-url https://evil.test\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = depgraph.ParsePythonRequirements(data, depgraph.Limits{MaxNodes: 64, MaxEdges: 256, MaxDepth: 8, MaxBytes: 1 << 20, MaxMissing: 8})
	})
}
