package depgraph

import (
	"errors"
	"testing"

	"github.com/aaryx/kernveil/internal/pkgid"
)

func TestDepgraph_M081_ValidationErrorsHelpersAndSources(t *testing.T) {
	// Node & Edge validation bounds.
	gOverNodes := Graph{Nodes: make([]Node, 3)}
	if err := gOverNodes.Validate(Limits{MaxNodes: 2, MaxEdges: 10, MaxBytes: 1024, MaxDepth: 5}); !errors.Is(err, ErrGraphTooLarge) {
		t.Fatalf("expected ErrGraphTooLarge for nodes, got %v", err)
	}
	gOverEdges := Graph{
		Nodes: []Node{{Ecosystem: pkgid.EcosystemNPM, Name: "a", Version: "1.0.0"}},
		Edges: make([]Edge, 3),
	}
	if err := gOverEdges.Validate(Limits{MaxNodes: 5, MaxEdges: 2, MaxBytes: 1024, MaxDepth: 5}); !errors.Is(err, ErrGraphTooLarge) {
		t.Fatalf("expected ErrGraphTooLarge for edges, got %v", err)
	}

	// Empty name/version, duplicate node ID, conflicting metadata on same name@version.
	gBadNode := Graph{Nodes: []Node{{Ecosystem: pkgid.EcosystemNPM, Name: "", Version: "1.0.0"}}}
	if err := gBadNode.Validate(DefaultLimits()); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("expected ErrIdentityConflict on empty name, got %v", err)
	}
	n1 := Node{Ecosystem: pkgid.EcosystemNPM, Name: "pkg", Version: "1.0.0", Integrity: "sha512-a", ResolvedURL: "https://r/1"}
	gDup := Graph{Nodes: []Node{n1, n1}}
	if err := gDup.Validate(DefaultLimits()); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("expected ErrIdentityConflict on duplicate ID, got %v", err)
	}
	nDiff := Node{
		Ecosystem:   pkgid.EcosystemNPM,
		Name:        "pkg",
		Version:     "1.0.0",
		Path:        "node_modules/sub/node_modules/pkg",
		Integrity:   "sha512-different",
		ResolvedURL: "https://r/2",
		Digests:     map[string]string{"sha256": "abc"},
	}
	gConflict := Graph{Nodes: []Node{n1, nDiff}}
	if err := gConflict.Validate(DefaultLimits()); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("expected ErrIdentityConflict on mismatched fingerprint, got %v", err)
	}

	// Missing edge target / source.
	gMissingTarget := Graph{
		Nodes: []Node{n1},
		Edges: []Edge{{From: n1.ID(), To: "missing-id"}},
	}
	if err := gMissingTarget.Validate(DefaultLimits()); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("expected ErrIdentityConflict on missing edge target, got %v", err)
	}
	gMissingSource := Graph{
		Nodes: []Node{n1},
		Edges: []Edge{{From: "missing-src", To: n1.ID()}},
	}
	if err := gMissingSource.Validate(DefaultLimits()); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("expected ErrIdentityConflict on missing edge source, got %v", err)
	}

	// npmNameFromPath + classifySource coverage.
	for _, tc := range []struct {
		p    string
		name string
		ok   bool
	}{
		{"node_modules/lodash", "lodash", true},
		{"node_modules/@scope/pkg", "@scope/pkg", true},
		{"node_modules/@scope/pkg/sub", "", false},
		{"node_modules/a/b", "", false},
		{"not_modules/x", "", false},
	} {
		got, ok := npmNameFromPath(tc.p)
		if got != tc.name || ok != tc.ok {
			t.Errorf("npmNameFromPath(%q) = (%q,%v), want (%q,%v)", tc.p, got, ok, tc.name, tc.ok)
		}
	}
	for _, tc := range []struct {
		url  string
		want Source
	}{
		{"", SourceUnsupportedKind},
		{"git+https://github.com/a/b.git", SourceGit},
		{"file:./vendor/pkg.tgz", SourceLocalArchive},
		{"file:./local-dir", SourceLocalDirectory},
		{"https://registry.npmjs.org/a/-/a-1.0.0.tgz", SourceRegistry},
		{"ftp://example.com/a.tgz", SourceUnsupportedKind},
	} {
		if got := classifySource(tc.url); got != tc.want {
			t.Errorf("classifySource(%q) = %s, want %s", tc.url, got, tc.want)
		}
	}
}
