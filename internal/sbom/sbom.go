// Package sbom exports a CycloneDX 1.5 JSON dependency inventory from a verified
// installation plan.
//
// Scope statement: the produced document is a RESOLVED dependency inventory derived
// from a plan, not an installed-state inventory. It never claims to describe what is
// actually present on a host. The inventory scope is recorded in metadata.properties
// so consumers cannot mistake it for post-install evidence.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aaryx/kernveil/internal/buildinfo"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/installplan"
)

// Schema/spec constants.
const (
	BOMFormat            = "CycloneDX"
	SpecVersion          = "1.5"
	ScopeProperty        = "kernveil:inventory_scope"
	ScopeResolved        = "RESOLVED_NOT_INSTALLED"
	VerificationProperty = "kernveil:artifact_verification"
	PlanProperty         = "kernveil:installation_plan"
)

// Hash is one CycloneDX hash entry.
type Hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// Property is one CycloneDX name/value property.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Component is one CycloneDX component.
type Component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	PURL       string     `json:"purl,omitempty"`
	Hashes     []Hash     `json:"hashes,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// Dependency is one CycloneDX dependency relationship.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Metadata is the CycloneDX document metadata.
type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      []Tool     `json:"tools,omitempty"`
	Component  *Component `json:"component,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// Tool describes the producing tool.
type Tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Document is a CycloneDX 1.5 BOM.
type Document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

var ErrInvalidDocument = errors.New("invalid CycloneDX document")

// FromPlan builds a deterministic CycloneDX document from a verified plan.
func FromPlan(p installplan.Plan, timestamp string) (Document, error) {
	if err := p.VerifyIntegrity(); err != nil {
		return Document{}, fmt.Errorf("plan is not usable for SBOM export: %w", err)
	}
	if !p.Verification.ArtifactDigestVerified {
		return Document{}, fmt.Errorf("plan is not usable for SBOM export: artifact digests were not verified")
	}
	sum := sha256.Sum256([]byte(p.PlanDigest))
	serial := "urn:uuid:" + formatUUID(sum[:16])

	doc := Document{
		BOMFormat:    BOMFormat,
		SpecVersion:  SpecVersion,
		SerialNumber: serial,
		Version:      1,
		Metadata: Metadata{
			Timestamp: timestamp,
			Tools: []Tool{{
				Vendor:  "KERNVEIL",
				Name:    "kernveil",
				Version: buildinfo.Version,
			}},
			Properties: []Property{
				{Name: ScopeProperty, Value: ScopeResolved},
				{Name: VerificationProperty, Value: verifiedString(p.Verification.ArtifactDigestVerified)},
				{Name: PlanProperty, Value: p.PlanID + ":" + p.PlanDigest},
			},
		},
		Components:   []Component{},
		Dependencies: []Dependency{},
	}

	// Components come from the exact resolved graph, enriched with artifact hashes.
	hashesByName := make(map[string][]Hash)
	statusByName := make(map[string]string)
	for _, a := range p.Artifacts {
		key := a.Ecosystem + "/" + a.Name + "@" + a.Version
		for _, d := range a.Digests {
			hashesByName[key] = append(hashesByName[key], Hash{Alg: cyclonedxAlg(d.Algorithm), Content: d.Hex})
		}
		statusByName[key] = a.Status
	}
	for _, n := range p.Graph.Nodes {
		key := n.Ecosystem + "/" + n.Name + "@" + n.Version
		comp := Component{
			Type:    "library",
			BOMRef:  key,
			Name:    n.Name,
			Version: n.Version,
			PURL:    purl(n.Ecosystem, n.Name, n.Version),
			Hashes:  dedupeHashes(hashesByName[key]),
			Properties: []Property{
				{Name: VerificationProperty, Value: statusByName[key]},
				{Name: "kernveil:source", Value: string(n.Source)},
			},
		}
		doc.Components = append(doc.Components, comp)
	}
	sort.Slice(doc.Components, func(i, j int) bool { return doc.Components[i].BOMRef < doc.Components[j].BOMRef })

	dependsOn := make(map[string][]string, len(p.Graph.Nodes))
	for _, e := range p.Graph.Edges {
		dependsOn[e.From] = append(dependsOn[e.From], e.To)
	}
	refs := make([]string, 0, len(dependsOn))
	for ref := range dependsOn {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		deps := append([]string(nil), dependsOn[ref]...)
		sort.Strings(deps)
		doc.Dependencies = append(doc.Dependencies, Dependency{Ref: ref, DependsOn: deps})
	}
	if err := doc.Validate(); err != nil {
		return Document{}, err
	}
	return doc, nil
}

// Marshal renders indented JSON with a trailing newline.
func (d Document) Marshal() ([]byte, error) {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Digest returns a deterministic digest of the document for evidence.
func (d Document) Digest() (string, error) {
	canon, err := identity.MarshalCanonical(d)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Validate performs structural conformance checks for the supported profile.
func (d Document) Validate() error {
	if d.BOMFormat != BOMFormat {
		return fmt.Errorf("%w: bomFormat %q", ErrInvalidDocument, d.BOMFormat)
	}
	if d.SpecVersion != SpecVersion {
		return fmt.Errorf("%w: specVersion %q", ErrInvalidDocument, d.SpecVersion)
	}
	if !strings.HasPrefix(d.SerialNumber, "urn:uuid:") || len(d.SerialNumber) != len("urn:uuid:")+36 {
		return fmt.Errorf("%w: serialNumber %q", ErrInvalidDocument, d.SerialNumber)
	}
	if d.Version < 1 {
		return fmt.Errorf("%w: version must be >= 1", ErrInvalidDocument)
	}
	if len(d.Components) == 0 {
		return fmt.Errorf("%w: no components", ErrInvalidDocument)
	}
	refs := make(map[string]struct{}, len(d.Components))
	for _, c := range d.Components {
		if c.Type == "" || c.BOMRef == "" || c.Name == "" || c.Version == "" {
			return fmt.Errorf("%w: incomplete component %+v", ErrInvalidDocument, c)
		}
		if c.Type != "library" && c.Type != "application" {
			return fmt.Errorf("%w: unsupported component type %q", ErrInvalidDocument, c.Type)
		}
		if _, dup := refs[c.BOMRef]; dup {
			return fmt.Errorf("%w: duplicate bom-ref %q", ErrInvalidDocument, c.BOMRef)
		}
		refs[c.BOMRef] = struct{}{}
		if c.PURL != "" && !strings.HasPrefix(c.PURL, "pkg:") {
			return fmt.Errorf("%w: invalid purl %q", ErrInvalidDocument, c.PURL)
		}
		for _, h := range c.Hashes {
			if h.Alg == "" || h.Content == "" {
				return fmt.Errorf("%w: incomplete hash in %q", ErrInvalidDocument, c.BOMRef)
			}
		}
	}
	for _, dep := range d.Dependencies {
		if _, ok := refs[dep.Ref]; !ok {
			return fmt.Errorf("%w: dependency ref %q is not a component", ErrInvalidDocument, dep.Ref)
		}
		for _, target := range dep.DependsOn {
			if _, ok := refs[target]; !ok {
				return fmt.Errorf("%w: dependency target %q is not a component", ErrInvalidDocument, target)
			}
		}
	}
	return nil
}

func purl(ecosystem, name, version string) string {
	switch ecosystem {
	case "pypi":
		return "pkg:pypi/" + strings.ToLower(name) + "@" + version
	case "npm":
		return "pkg:npm/" + strings.ReplaceAll(name, "@", "%40") + "@" + version
	default:
		return ""
	}
}

func dedupeHashes(in []Hash) []Hash {
	seen := map[string]struct{}{}
	out := make([]Hash, 0, len(in))
	for _, h := range in {
		key := h.Alg + ":" + h.Content
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Alg != out[j].Alg {
			return out[i].Alg < out[j].Alg
		}
		return out[i].Content < out[j].Content
	})
	return out
}

func cyclonedxAlg(algo string) string {
	switch strings.ToLower(algo) {
	case "sha512":
		return "SHA-512"
	case "sha256":
		return "SHA-256"
	case "sha1":
		return "SHA-1"
	default:
		return strings.ToUpper(algo)
	}
}

func verifiedString(v bool) string {
	if v {
		return installplan.VerificationVerified
	}
	return installplan.VerificationUnverified
}

func formatUUID(b []byte) string {
	h := hex.EncodeToString(b)
	if len(h) < 32 {
		return ""
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
