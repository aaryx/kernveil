package supplypolicy_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/pkgid"
	"github.com/kernveil/kernveil/internal/provenance"
	"github.com/kernveil/kernveil/internal/supplypolicy"
	"github.com/kernveil/kernveil/internal/vuln"
)

func mustIdentity(t *testing.T, eco, spec string) pkgid.Identity {
	t.Helper()
	id, err := pkgid.Parse(eco, spec, pkgid.Options{})
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	return id
}

func intPtr(v int) *int { return &v }

func baseCandidate(t *testing.T) supplypolicy.Candidate {
	t.Helper()
	id := mustIdentity(t, "npm", "lodash@4.17.21")
	digest := artifact.Digest{Algorithm: "sha512", Hex: strings.Repeat("a", 128)}
	g := &depgraph.Graph{
		Ecosystem: "npm",
		Nodes: []depgraph.Node{{
			Ecosystem: "npm", Name: "lodash", Version: "4.17.21",
			Source: depgraph.SourceRegistry, Digests: map[string]string{"sha512": digest.Hex},
		}},
		Completeness: depgraph.Completeness{ClosureEstablished: true, PinnedSet: true},
	}
	return supplypolicy.Candidate{
		Identity:          id,
		MetadataPresent:   true,
		MetadataFetchedAt: time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC),
		PackageAgeDays:    intPtr(400),
		VersionAgeDays:    intPtr(30),
		Artifacts: []supplypolicy.ArtifactEvidence{{
			Filename: "lodash-4.17.21.tgz", DeclaredDigests: []artifact.Digest{digest}, VerifiedDigest: digest.String(),
		}},
		Provenance:      provenance.Result{Status: provenance.StatusUnsupported},
		Vulnerabilities: vuln.Result{Status: vuln.StatusNone},
		Graph:           g,
	}
}

func newEngine(t *testing.T, mutate func(*supplypolicy.Policy)) *supplypolicy.Engine {
	t.Helper()
	p := supplypolicy.DefaultPolicy()
	if mutate != nil {
		mutate(&p)
	}
	e, err := supplypolicy.New(p)
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	return e
}

var evalNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func TestDefaultPolicyAllowsFullyVerifiedCandidate(t *testing.T) {
	e := newEngine(t, nil)
	dec := e.Evaluate(baseCandidate(t), evalNow)
	if !dec.Allowed || dec.PrimaryReason != supplypolicy.CodePolicyChecksSatisfied {
		t.Fatalf("expected allow, got %+v", dec)
	}
	if dec.PolicyDigest == "" || len(dec.PolicyDigest) != 64 {
		t.Fatalf("policy digest missing: %+v", dec)
	}
}

func TestDenyPrecedenceAndAllowlistCannotBypass(t *testing.T) {
	e := newEngine(t, func(p *supplypolicy.Policy) {
		p.PackageAllowlist = []string{"npm:lodash"}
		p.PackageDenylist = []string{"npm:lodash"}
		p.RequireArtifactDigest = true
	})
	c := baseCandidate(t)
	c.Artifacts = nil // digest requirement cannot be satisfied
	dec := e.Evaluate(c, evalNow)
	if dec.Allowed {
		t.Fatal("denylist + allowlist must deny")
	}
	if dec.PrimaryReason != supplypolicy.CodePackageDenied {
		t.Fatalf("expected PACKAGE_DENIED primary, got %s (%v)", dec.PrimaryReason, dec.ReasonCodes)
	}
	foundDigest := false
	for _, code := range dec.ReasonCodes {
		if code == supplypolicy.CodeArtifactDigestMismatch || code == supplypolicy.CodeArtifactMissing {
			foundDigest = true
		}
	}
	if !foundDigest {
		t.Fatalf("allowlist must not bypass digest verification: %v", dec.ReasonCodes)
	}
}

func TestAgePoliciesAreSeparateAndFailClosed(t *testing.T) {
	e := newEngine(t, func(p *supplypolicy.Policy) {
		p.MinPackageAgeDays = 90
		p.MinVersionAgeDays = 60
	})
	c := baseCandidate(t)
	c.VersionAgeDays = intPtr(10)
	dec := e.Evaluate(c, evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeVersionAgeFailed {
		t.Fatalf("expected VERSION_AGE_POLICY_FAILED, got %+v", dec)
	}
	c.VersionAgeDays = nil
	dec = e.Evaluate(c, evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeMetadataIncomplete {
		t.Fatalf("unknown version age must fail closed, got %+v", dec)
	}
	c = baseCandidate(t)
	c.PackageAgeDays = intPtr(3)
	dec = e.Evaluate(c, evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodePackageAgeFailed {
		t.Fatalf("expected PACKAGE_AGE_POLICY_FAILED, got %+v", dec)
	}
}

func TestAllowlistAgeBypassIsExplicit(t *testing.T) {
	e := newEngine(t, func(p *supplypolicy.Policy) {
		p.PackageAllowlist = []string{"npm:lodash"}
		p.AllowlistBypassesAge = true
		p.MinPackageAgeDays = 1000
	})
	c := baseCandidate(t)
	if dec := e.Evaluate(c, evalNow); !dec.Allowed {
		t.Fatalf("explicit allowlist age bypass should allow, got %+v", dec)
	}
	e = newEngine(t, func(p *supplypolicy.Policy) {
		p.PackageAllowlist = []string{"npm:lodash"}
		p.AllowlistBypassesAge = false
		p.MinPackageAgeDays = 1000
	})
	if dec := e.Evaluate(baseCandidate(t), evalNow); dec.Allowed {
		t.Fatal("allowlist must not bypass age by default")
	}
}

func TestIdentityRegistryAndConstraintRestrictions(t *testing.T) {
	e := newEngine(t, nil)
	rangeID := mustIdentity(t, "npm", "lodash@^4")
	c := baseCandidate(t)
	c.Identity = rangeID
	dec := e.Evaluate(c, evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeConstraintUnsupported {
		t.Fatalf("range must be denied as unsupported, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) { p.RegistryHosts = []string{"registry.example"} })
	dec = e.Evaluate(baseCandidate(t), evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeRegistryDenied {
		t.Fatalf("unapproved registry host must deny, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) { p.Ecosystems = []string{"pypi"} })
	dec = e.Evaluate(baseCandidate(t), evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeEcosystemDenied {
		t.Fatalf("unapproved ecosystem must deny, got %+v", dec)
	}

	e = newEngine(t, nil)
	c = baseCandidate(t)
	c.Identity.SourceKind = pkgid.SourceGit
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeDependencySourceDenied {
		t.Fatalf("git source must deny, got %+v", dec)
	}
}

func TestMetadataFreshnessAndAvailability(t *testing.T) {
	e := newEngine(t, nil)
	c := baseCandidate(t)
	c.MetadataPresent = false
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeVerificationRequired {
		t.Fatalf("missing metadata must deny, got %+v", dec)
	}
	c = baseCandidate(t)
	c.MetadataFetchedAt = evalNow.Add(-2 * time.Hour)
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeMetadataStale {
		t.Fatalf("stale metadata must deny, got %+v", dec)
	}
	c = baseCandidate(t)
	c.LookupError = supplypolicy.CodePackageNotFound
	dec := e.Evaluate(c, evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodePackageNotFound {
		t.Fatalf("package-not-found must be preserved, got %+v", dec)
	}
}

func TestArtifactDigestAndProvenanceRequirements(t *testing.T) {
	e := newEngine(t, nil)
	c := baseCandidate(t)
	c.Artifacts[0].VerifiedDigest = "sha512:" + strings.Repeat("b", 128)
	dec := e.Evaluate(c, evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeArtifactDigestMismatch {
		t.Fatalf("unverified digest must deny, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) { p.RequireProvenance = true })
	dec = e.Evaluate(baseCandidate(t), evalNow)
	if dec.Allowed || dec.PrimaryReason != supplypolicy.CodeProvenanceRequired {
		t.Fatalf("required provenance must fail closed, got %+v", dec)
	}
	c = baseCandidate(t)
	c.Provenance = provenance.Result{Status: provenance.StatusVerified, Verified: true}
	if dec := e.Evaluate(c, evalNow); !dec.Allowed {
		t.Fatalf("verified provenance should allow, got %+v", dec)
	}
}

func TestVulnerabilityPolicy(t *testing.T) {
	advisory := vuln.Advisory{ID: "OSV-1", Severity: vuln.SeverityCritical}

	e := newEngine(t, func(p *supplypolicy.Policy) { p.Vulnerabilities.DenyAny = true })
	c := baseCandidate(t)
	c.Vulnerabilities = vuln.Result{Status: vuln.StatusFound, Advisories: []vuln.Advisory{advisory}}
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeVulnerabilityFailed {
		t.Fatalf("DenyAny must deny, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) { p.Vulnerabilities.MaxSeverity = vuln.SeverityModerate })
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeVulnerabilityFailed {
		t.Fatalf("severity threshold must deny, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) {
		p.Vulnerabilities.MaxSeverity = ""
		p.Vulnerabilities.AllowUnknownSeverity = false
	})
	c.Vulnerabilities = vuln.Result{Status: vuln.StatusFound, Advisories: []vuln.Advisory{{ID: "OSV-2"}}}
	if dec := e.Evaluate(c, evalNow); dec.Allowed {
		t.Fatal("unknown severity must deny by default")
	}

	e = newEngine(t, func(p *supplypolicy.Policy) { p.Vulnerabilities.RequireProvider = true })
	c = baseCandidate(t)
	c.Vulnerabilities = vuln.Result{Status: vuln.StatusUnavailable}
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeVulnerabilityUnavailable {
		t.Fatalf("unavailable provider must deny, got %+v", dec)
	}

	c.Vulnerabilities = vuln.Result{Status: vuln.StatusFound, Advisories: []vuln.Advisory{{ID: "OSV-3", Severity: vuln.SeverityLow, Withdrawn: true}}}
	if dec := e.Evaluate(c, evalNow); !dec.Allowed {
		t.Fatalf("withdrawn advisory should not deny under default policy: %+v", dec)
	}
}

func TestDependencyGraphPolicies(t *testing.T) {
	e := newEngine(t, nil)
	c := baseCandidate(t)
	c.Graph.Completeness.ClosureEstablished = false
	c.Graph.Completeness.Reason = "LOCKFILE_EDGE_UNRESOLVED"
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeDependencyGraphIncomplete {
		t.Fatalf("incomplete closure must deny, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) { p.MaxDependencyCount = 0 })
	c = baseCandidate(t)
	c.Graph.Nodes = append(c.Graph.Nodes, depgraph.Node{Ecosystem: "npm", Name: "x", Version: "1.0.0", Source: depgraph.SourceGit})
	c.Graph.Completeness.ClosureEstablished = true
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeDependencySourceDenied {
		t.Fatalf("unapproved dependency source must deny, got %+v", dec)
	}

	e = newEngine(t, nil)
	c = baseCandidate(t)
	c.Graph.Nodes[0].HasInstallScript = true
	if dec := e.Evaluate(c, evalNow); dec.Allowed || dec.PrimaryReason != supplypolicy.CodeInstallScriptProhibited {
		t.Fatalf("install scripts must deny, got %+v", dec)
	}

	e = newEngine(t, func(p *supplypolicy.Policy) {
		p.MaxDependencyCount = 0
		p.MaxDependencyDepth = 0
		p.RequireCompleteClosure = false
	})
	c = baseCandidate(t)
	c.Graph = nil
	if dec := e.Evaluate(c, evalNow); !dec.Allowed {
		t.Fatalf("graph may be omitted only when closure is not required: %+v", dec)
	}
}

func TestEvaluateIsDeterministic(t *testing.T) {
	e := newEngine(t, nil)
	c := baseCandidate(t)
	first := e.Evaluate(c, evalNow)
	second := e.Evaluate(c, evalNow)
	first.EvaluatedAt, second.EvaluatedAt = "", ""
	if first.PrimaryReason != second.PrimaryReason || first.Allowed != second.Allowed || len(first.ReasonCodes) != len(second.ReasonCodes) {
		t.Fatalf("non-deterministic decisions: %+v vs %+v", first, second)
	}
	if p1, _ := e.Policy().Digest(); p1 != e.PolicyDigest() {
		t.Fatal("policy digest mismatch")
	}
}

func FuzzParsePolicy(f *testing.F) {
	p := supplypolicy.DefaultPolicy()
	data, _ := json.Marshal(p)
	f.Add(data)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":1,"policy_version":"x"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := supplypolicy.Parse(data)
		if err != nil {
			return
		}
		if parsed.PolicyVersion == "" {
			t.Fatalf("accepted policy without version: %+v", parsed)
		}
	})
}

func TestPolicyValidationAndStrictParsing(t *testing.T) {
	bad := supplypolicy.DefaultPolicy()
	bad.Vulnerabilities.MaxSeverity = "SEVERE"
	if _, err := supplypolicy.New(bad); err == nil {
		t.Fatal("expected invalid severity rejection")
	}
	bad = supplypolicy.DefaultPolicy()
	bad.AllowedSources = []string{"TORRENT"}
	if _, err := supplypolicy.New(bad); err == nil {
		t.Fatal("expected invalid source rejection")
	}
	if _, err := supplypolicy.Parse([]byte(`{"schema_version":1,"policy_version":"x","schema_version":1}`)); err == nil {
		t.Fatal("expected duplicate key rejection")
	}
	if _, err := supplypolicy.Parse([]byte(`{"schema_version":1,"policy_version":"x","unknown":true}`)); err == nil {
		t.Fatal("expected unknown field rejection")
	}
	if _, err := supplypolicy.Parse([]byte(`{`)); err == nil {
		t.Fatal("expected malformed JSON rejection")
	}
}
