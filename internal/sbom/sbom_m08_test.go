package sbom_test

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/depgraph"
	"github.com/aaryx/kernveil/internal/installplan"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/sbom"
)

func TestSBOM_Mission08_ValidationPyPIAndHashEdgeCases(t *testing.T) {
	p := samplePlan(t)

	// Unverified artifact plan must be refused.
	unverified := p
	unverified.Verification.ArtifactDigestVerified = false
	if _, err := sbom.FromPlan(unverified, ""); err == nil {
		t.Fatal("expected FromPlan to refuse plan without ArtifactDigestVerified")
	}

	// PyPI + multiple hash algorithms (sha1, sha256, custom) + duplicates.
	root, _ := pkgid.Parse("pypi", "requests==2.32.3", pkgid.Options{})
	d256 := artifact.Digest{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	d1 := artifact.Digest{Algorithm: "sha1", Hex: strings.Repeat("b", 40)}
	dCustom := artifact.Digest{Algorithm: "blake2b", Hex: strings.Repeat("c", 64)}
	pypiPlan := installplan.Plan{
		Ecosystem:          "pypi",
		Operation:          installplan.OperationPipInstallHashes,
		TargetDir:          filepath.Join(t.TempDir(), "venv"),
		InstallInput:       "requirements.lock",
		InstallInputDigest: installplan.InputDigest([]byte("requests==2.32.3\n")),
		RootIdentity:       root,
		PolicyVersion:      "2026-12-01.v1",
		PolicyDigest:       strings.Repeat("d", 64),
		Graph: depgraph.Graph{
			Ecosystem:    "pypi",
			Roots:        []string{"pypi/requests@2.32.3"},
			Nodes:        []depgraph.Node{{Ecosystem: "pypi", Name: "Requests", Version: "2.32.3", Source: depgraph.SourceRegistry}},
			Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
		},
		Artifacts: []installplan.ArtifactRecord{
			{
				Ecosystem: "pypi", Name: "Requests", Version: "2.32.3", Filename: "requests-2.32.3.whl",
				Digests: []artifact.Digest{d256, d256, d1, dCustom}, VerifiedDigest: d256.String(), Status: installplan.VerificationVerified,
			},
		},
		Verification: installplan.Verification{
			MetadataVerified: true, ArtifactDigestVerified: true, ClosureEstablished: true, PinnedSetComplete: true,
		},
	}
	var err error
	pypiPlan, err = installplan.New(pypiPlan, sbomNow)
	if err != nil {
		t.Fatalf("pypi plan: %v", err)
	}
	doc, err := sbom.FromPlan(pypiPlan, "")
	if err != nil {
		t.Fatalf("FromPlan PyPI failed: %v", err)
	}
	if err := doc.Validate(); err != nil {
		t.Fatalf("PyPI CycloneDX validate failed: %v", err)
	}
	if doc.Components[0].PURL != "pkg:pypi/requests@2.32.3" {
		t.Fatalf("unexpected PyPI PURL: %q", doc.Components[0].PURL)
	}
	if len(doc.Components[0].Hashes) != 3 {
		t.Fatalf("expected 3 deduplicated sorted hashes, got %+v", doc.Components[0].Hashes)
	}

	// Negative validation matrix for Document.Validate().
	badCases := []struct {
		name   string
		mutate func(*sbom.Document)
	}{
		{"wrong bomFormat", func(d *sbom.Document) { d.BOMFormat = "SPDX" }},
		{"wrong specVersion", func(d *sbom.Document) { d.SpecVersion = "1.4" }},
		{"bad serialNumber", func(d *sbom.Document) { d.SerialNumber = "invalid" }},
		{"version zero", func(d *sbom.Document) { d.Version = 0 }},
		{"no components", func(d *sbom.Document) { d.Components = nil }},
		{"incomplete component", func(d *sbom.Document) { d.Components[0].Version = "" }},
		{"unsupported component type", func(d *sbom.Document) { d.Components[0].Type = "firmware" }},
		{"duplicate bom-ref", func(d *sbom.Document) { d.Components = append(d.Components, d.Components[0]) }},
		{"invalid purl", func(d *sbom.Document) { d.Components[0].PURL = "https://example.com/bad" }},
		{"incomplete hash", func(d *sbom.Document) { d.Components[0].Hashes = []sbom.Hash{{Alg: "SHA-256"}} }},
		{"unknown dependency ref", func(d *sbom.Document) { d.Dependencies = []sbom.Dependency{{Ref: "missing"}} }},
		{"unknown dependency target", func(d *sbom.Document) {
			d.Dependencies = []sbom.Dependency{{Ref: d.Components[0].BOMRef, DependsOn: []string{"missing"}}}
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cloned := doc
			cloned.Components = append([]sbom.Component(nil), doc.Components...)
			cloned.Dependencies = append([]sbom.Dependency(nil), doc.Dependencies...)
			tc.mutate(&cloned)
			if err := cloned.Validate(); !errors.Is(err, sbom.ErrInvalidDocument) {
				t.Fatalf("%s: expected ErrInvalidDocument, got %v", tc.name, err)
			}
		})
	}
}
