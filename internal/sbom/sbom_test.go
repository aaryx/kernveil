package sbom_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/installplan"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/sbom"
)

var sbomNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func samplePlan(t *testing.T) installplan.Plan {
	t.Helper()
	root, err := pkgid.Parse("npm", "app@1.0.0", pkgid.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d1 := artifact.Digest{Algorithm: "sha512", Hex: strings.Repeat("a", 128)}
	d2 := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("b", 64)}
	p := installplan.Plan{
		Ecosystem:          "npm",
		Operation:          installplan.OperationNPMCI,
		TargetDir:          filepath.Join(t.TempDir(), "project"),
		InstallInput:       "package-lock.json",
		InstallInputDigest: installplan.InputDigest([]byte(`{"lockfileVersion":3}`)),
		RootIdentity:       root,
		PolicyVersion:      "2026-12-01.v1",
		PolicyDigest:       strings.Repeat("c", 64),
		Graph: depgraph.Graph{
			Ecosystem: "npm",
			Roots:     []string{"npm/app@1.0.0"},
			Nodes: []depgraph.Node{
				{Ecosystem: "npm", Name: "app", Version: "1.0.0", Source: depgraph.SourceRegistry},
				{Ecosystem: "npm", Name: "@scope/dep", Version: "2.0.0", Source: depgraph.SourceRegistry},
			},
			Edges:        []depgraph.Edge{{From: "npm/app@1.0.0", To: "npm/@scope/dep@2.0.0"}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
		},
		Artifacts: []installplan.ArtifactRecord{
			{Ecosystem: "npm", Name: "app", Version: "1.0.0", Filename: "app-1.0.0.tgz",
				Digests: []artifact.Digest{d1}, VerifiedDigest: d1.String(), Status: installplan.VerificationVerified},
			{Ecosystem: "npm", Name: "@scope/dep", Version: "2.0.0", Filename: "dep-2.0.0.tgz",
				Digests: []artifact.Digest{d2}, VerifiedDigest: d2.String(), Status: installplan.VerificationVerified},
		},
		Verification: installplan.Verification{
			MetadataVerified: true, ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true,
		},
	}
	p, err = installplan.New(p, sbomNow)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	return p
}

func TestFromPlanProducesScopedCycloneDX(t *testing.T) {
	p := samplePlan(t)
	doc, err := sbom.FromPlan(p, sbomNow.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("sbom: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" {
		t.Fatalf("unexpected format: %+v", doc)
	}
	if len(doc.Components) != 2 || len(doc.Dependencies) != 1 {
		t.Fatalf("unexpected components/dependencies: %d %d", len(doc.Components), len(doc.Dependencies))
	}
	byRef := map[string]sbom.Component{}
	for _, c := range doc.Components {
		byRef[c.BOMRef] = c
	}
	if byRef["npm/@scope/dep@2.0.0"].PURL != "pkg:npm/%40scope/dep@2.0.0" {
		t.Fatalf("unexpected purl %q", byRef["npm/@scope/dep@2.0.0"].PURL)
	}
	app := byRef["npm/app@1.0.0"]
	if len(app.Hashes) != 1 || app.Hashes[0].Alg != "SHA-512" {
		t.Fatalf("missing artifact hash: %+v", app)
	}
	if doc.Dependencies[0].Ref != "npm/app@1.0.0" || len(doc.Dependencies[0].DependsOn) != 1 {
		t.Fatalf("unexpected dependency edge: %+v", doc.Dependencies[0])
	}
	scope := ""
	for _, prop := range doc.Metadata.Properties {
		if prop.Name == sbom.ScopeProperty {
			scope = prop.Value
		}
	}
	if scope != sbom.ScopeResolved {
		t.Fatalf("inventory scope must be explicit, got %q", scope)
	}
	if err := doc.Validate(); err != nil {
		t.Fatalf("generated document failed validation: %v", err)
	}
	data, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var decoded sbom.Document
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	d1, _ := doc.Digest()
	d2, _ := doc.Digest()
	if d1 != d2 || len(d1) != 64 {
		t.Fatalf("document digest is not deterministic: %q %q", d1, d2)
	}
}

func TestFromPlanRejectsUnverifiedOrModifiedPlans(t *testing.T) {
	p := samplePlan(t)
	p.Verification.ArtifactDigestVerified = false
	p, err := installplan.New(p, sbomNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sbom.FromPlan(p, sbomNow.Format(time.RFC3339)); err == nil {
		t.Fatal("unverified plan must not produce a BOM")
	}

	p = samplePlan(t)
	p.Artifacts[0].Digests[0].Hex = strings.Repeat("f", 128)
	if _, err := sbom.FromPlan(p, sbomNow.Format(time.RFC3339)); err == nil {
		t.Fatal("modified plan must not produce a BOM")
	}
}

func TestDocumentValidationRejectsInconsistentBOM(t *testing.T) {
	p := samplePlan(t)
	doc, err := sbom.FromPlan(p, sbomNow.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	bad := doc
	bad.Dependencies = []sbom.Dependency{{Ref: "npm/missing@1.0.0"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("dangling dependency ref must be rejected")
	}
	bad = doc
	bad.Components = append(bad.Components, bad.Components[0])
	if err := bad.Validate(); err == nil {
		t.Fatal("duplicate bom-ref must be rejected")
	}
	bad = doc
	bad.SpecVersion = "1.4"
	if err := bad.Validate(); err == nil {
		t.Fatal("unsupported spec version must be rejected")
	}
}
