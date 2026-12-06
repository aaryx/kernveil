// Package supplypolicy implements KERNVEIL's deterministic supply-chain policy engine.
//
// Evaluation is total and order-independent: every mandatory requirement is
// evaluated and every failure is reported with a stable reason code. The first
// failure in precedence order becomes the primary reason. An allowlist entry never
// bypasses an absolute deny, artifact-digest verification, provenance verification,
// vulnerability limits or dependency-graph bounds; it can only relax age thresholds
// when explicitly configured to do so.
package supplypolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/aaryx/kernveil/internal/config"
	"github.com/aaryx/kernveil/internal/depgraph"
	"github.com/aaryx/kernveil/internal/identity"
	"github.com/aaryx/kernveil/internal/pkgid"
	"github.com/aaryx/kernveil/internal/provenance"
	"github.com/aaryx/kernveil/internal/typosquat"
	"github.com/aaryx/kernveil/internal/vuln"
)

// Stable reason codes. These are part of the CLI and audit contract.
const (
	CodePackageNotFound           = "PACKAGE_NOT_FOUND"
	CodeVersionNotFound           = "VERSION_NOT_FOUND"
	CodeRegistryUnavailable       = "REGISTRY_UNAVAILABLE"
	CodePackageAgeFailed          = "PACKAGE_AGE_POLICY_FAILED"
	CodeVersionAgeFailed          = "VERSION_AGE_POLICY_FAILED"
	CodePackageDenied             = "PACKAGE_DENIED"
	CodeRegistryDenied            = "REGISTRY_DENIED"
	CodeEcosystemDenied           = "ECOSYSTEM_DENIED"
	CodeIdentityAmbiguous         = "PACKAGE_IDENTITY_AMBIGUOUS"
	CodeConstraintUnsupported     = "VERSION_CONSTRAINT_UNSUPPORTED"
	CodeVulnerabilityFailed       = "VULNERABILITY_POLICY_FAILED"
	CodeVulnerabilityUnavailable  = "VULNERABILITY_PROVIDER_UNAVAILABLE"
	CodeProvenanceRequired        = "PROVENANCE_REQUIRED"
	CodeArtifactDigestMismatch    = "ARTIFACT_DIGEST_MISMATCH"
	CodeArtifactMissing           = "ARTIFACT_MISSING"
	CodeMetadataIncomplete        = "METADATA_INCOMPLETE"
	CodeMetadataStale             = "METADATA_STALE"
	CodeVerificationRequired      = "VERIFICATION_REQUIRED"
	CodeDependencySourceDenied    = "DEPENDENCY_SOURCE_DENIED"
	CodeDependencyGraphIncomplete = "DEPENDENCY_GRAPH_INCOMPLETE"
	CodeDependencyGraphTooLarge   = "DEPENDENCY_GRAPH_TOO_LARGE"
	CodeDependencyDepthExceeded   = "DEPENDENCY_DEPTH_EXCEEDED"
	CodeInstallScriptProhibited   = "INSTALL_SCRIPT_PROHIBITED"
	CodeSuspectedTyposquat        = "TYPOSQUAT_RISK_HIGH"
	CodePolicyChecksSatisfied     = "POLICY_CHECKS_SATISFIED"
	CodeExplicitlyAllowed         = "PACKAGE_EXPLICITLY_ALLOWED"
)

// VulnerabilityPolicy controls advisory-based decisions.
type VulnerabilityPolicy struct {
	// DenyAny denies when any non-withdrawn matching advisory exists.
	DenyAny bool `json:"deny_any"`
	// MaxSeverity denies when the highest stated severity exceeds this level.
	MaxSeverity string `json:"max_severity,omitempty"`
	// AllowUnknownSeverity permits advisories whose severity the provider did not state.
	AllowUnknownSeverity bool `json:"allow_unknown_severity"`
	// RequireProvider denies when the provider is unavailable or incomplete.
	RequireProvider bool `json:"require_provider"`
}

// Policy is the validated supply-chain policy document.
type Policy struct {
	SchemaVersion int    `json:"schema_version"`
	PolicyVersion string `json:"policy_version"`
	// Ecosystems restricts the accepted package ecosystems.
	Ecosystems []string `json:"ecosystems"`
	// Registries restricts approved registry identifiers (pypi, npm, ...).
	Registries []string `json:"registries"`
	// RegistryHosts restricts approved registry and artifact-download hosts.
	RegistryHosts     []string `json:"registry_hosts"`
	PackageAllowlist  []string `json:"package_allowlist,omitempty"`
	PackageDenylist   []string `json:"package_denylist,omitempty"`
	MinPackageAgeDays int      `json:"min_package_age_days"`
	MinVersionAgeDays int      `json:"min_version_age_days"`
	// AllowlistBypassesAge relaxes only the two age thresholds for allowlisted packages.
	AllowlistBypassesAge   bool `json:"allowlist_bypasses_age"`
	RequireArtifactDigest  bool `json:"require_artifact_digest"`
	RequireProvenance      bool `json:"require_provenance"`
	RequireCompleteClosure bool `json:"require_complete_closure"`
	AllowInstallScripts    bool `json:"allow_install_scripts"`
	// AllowedSources restricts dependency sources (REGISTRY, LOCAL_ARCHIVE, ...).
	AllowedSources     []string `json:"allowed_sources"`
	MaxDependencyDepth int      `json:"max_dependency_depth"`
	MaxDependencyCount int      `json:"max_dependency_count"`
	// MaxMetadataAgeSeconds bounds acceptable metadata freshness; 0 disables the check.
	MaxMetadataAgeSeconds int                 `json:"max_metadata_age_seconds"`
	DenyHighTyposquat     bool                `json:"deny_high_typosquat,omitempty"`
	Vulnerabilities       VulnerabilityPolicy `json:"vulnerabilities"`
}

// DefaultPolicy returns a strict policy suitable for a mediated install.
func DefaultPolicy() Policy {
	return Policy{
		SchemaVersion:          1,
		PolicyVersion:          "2026-12-01.v1",
		Ecosystems:             []string{pkgid.EcosystemPyPI, pkgid.EcosystemNPM},
		Registries:             []string{pkgid.RegistryPyPI, pkgid.RegistryNPM},
		RegistryHosts:          []string{"pypi.org", "files.pythonhosted.org", "registry.npmjs.org"},
		MinPackageAgeDays:      90,
		MinVersionAgeDays:      0,
		RequireArtifactDigest:  true,
		RequireProvenance:      false,
		RequireCompleteClosure: true,
		AllowInstallScripts:    false,
		AllowedSources:         []string{string(depgraph.SourceRegistry)},
		MaxDependencyDepth:     64,
		MaxDependencyCount:     5000,
		MaxMetadataAgeSeconds:  3600,
		Vulnerabilities: VulnerabilityPolicy{
			DenyAny:         false,
			MaxSeverity:     vuln.SeverityHigh,
			RequireProvider: false,
		},
	}
}

// FromConfig derives a policy from the legacy kernveil.json supply_chain block.
func FromConfig(c config.SupplyChainConfig) Policy {
	p := DefaultPolicy()
	p.MinPackageAgeDays = c.MinPackageAgeDays
	p.MinVersionAgeDays = c.MinVersionAgeDays
	p.PackageAllowlist = append(append([]string(nil), c.PyPIAllowlist...), c.NPMAllowlist...)
	p.PackageDenylist = append(append([]string(nil), c.PyPIDenylist...), c.NPMDenylist...)
	return p
}

// Parse strictly decodes and validates a policy document.
func Parse(data []byte) (Policy, error) {
	if len(data) == 0 {
		return Policy{}, errors.New("empty supply-chain policy")
	}
	if len(data) > 1<<20 {
		return Policy{}, errors.New("supply-chain policy exceeds 1 MiB")
	}
	if err := config.ValidateJSONStrict(data, 32); err != nil {
		return Policy{}, fmt.Errorf("strict json validation failed: %w", err)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("decode supply-chain policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// LoadFile reads, strictly decodes and validates a policy file.
func LoadFile(path string) (Policy, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Policy{}, fmt.Errorf("stat supply-chain policy: %w", err)
	}
	if info.IsDir() {
		return Policy{}, errors.New("supply-chain policy path is a directory")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read supply-chain policy: %w", err)
	}
	return Parse(data)
}

// Validate enforces policy coherence. It never accepts an ambiguous severity level.
func (p *Policy) Validate() error {
	if p.SchemaVersion != 1 {
		return fmt.Errorf("unsupported supply-chain policy schema_version %d", p.SchemaVersion)
	}
	if strings.TrimSpace(p.PolicyVersion) == "" {
		return errors.New("policy_version is required")
	}
	if len(p.Ecosystems) == 0 || len(p.Registries) == 0 || len(p.RegistryHosts) == 0 {
		return errors.New("ecosystems, registries and registry_hosts must not be empty")
	}
	for _, eco := range p.Ecosystems {
		if eco != pkgid.EcosystemPyPI && eco != pkgid.EcosystemNPM {
			return fmt.Errorf("unsupported ecosystem %q in policy", eco)
		}
	}
	for _, src := range p.AllowedSources {
		switch depgraph.Source(src) {
		case depgraph.SourceRegistry, depgraph.SourceLocalArchive, depgraph.SourceLocalDirectory,
			depgraph.SourceGit, depgraph.SourceDirectURL, depgraph.SourceWorkspace:
		default:
			return fmt.Errorf("unsupported dependency source %q", src)
		}
	}
	if p.MinPackageAgeDays < 0 || p.MinPackageAgeDays > 3650 {
		return errors.New("min_package_age_days out of bounds [0, 3650]")
	}
	if p.MinVersionAgeDays < 0 || p.MinVersionAgeDays > 3650 {
		return errors.New("min_version_age_days out of bounds [0, 3650]")
	}
	if p.MaxDependencyDepth < 0 || p.MaxDependencyDepth > 512 {
		return errors.New("max_dependency_depth out of bounds [0, 512]")
	}
	if p.MaxDependencyCount < 0 || p.MaxDependencyCount > 100000 {
		return errors.New("max_dependency_count out of bounds [0, 100000]")
	}
	if p.MaxMetadataAgeSeconds < 0 || p.MaxMetadataAgeSeconds > 2592000 {
		return errors.New("max_metadata_age_seconds out of bounds [0, 2592000]")
	}
	if p.Vulnerabilities.MaxSeverity != "" {
		switch strings.ToUpper(p.Vulnerabilities.MaxSeverity) {
		case vuln.SeverityCritical, vuln.SeverityHigh, vuln.SeverityModerate, vuln.SeverityMedium, vuln.SeverityLow:
		default:
			return fmt.Errorf("invalid vulnerability max_severity %q", p.Vulnerabilities.MaxSeverity)
		}
	}
	if len(p.PackageAllowlist)+len(p.PackageDenylist) > 10000 {
		return errors.New("package lists exceed 10000 entries")
	}
	return nil
}

// Digest returns a deterministic policy digest for plan binding.
func (p Policy) Digest() (string, error) {
	canon, err := identity.MarshalCanonical(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// ArtifactEvidence is one candidate artifact and its verification state.
type ArtifactEvidence struct {
	Filename        string            `json:"filename"`
	Kind            string            `json:"kind,omitempty"`
	DeclaredDigests []artifact.Digest `json:"declared_digests,omitempty"`
	// VerifiedDigest is the content address of bytes KERNVEIL actually hashed.
	VerifiedDigest string `json:"verified_digest,omitempty"`
	Size           int64  `json:"size,omitempty"`
	Attestation    bool   `json:"attestation_present,omitempty"`
}

// Candidate is all evidence available for one authorization decision.
type Candidate struct {
	Identity pkgid.Identity `json:"identity"`
	// MetadataPresent reports that complete registry metadata was obtained.
	MetadataPresent   bool               `json:"metadata_present"`
	MetadataFetchedAt time.Time          `json:"metadata_fetched_at,omitempty"`
	PackageAgeDays    *int               `json:"package_age_days,omitempty"`
	VersionAgeDays    *int               `json:"version_age_days,omitempty"`
	Artifacts         []ArtifactEvidence `json:"artifacts,omitempty"`
	Provenance        provenance.Result  `json:"provenance"`
	Vulnerabilities   vuln.Result        `json:"vulnerabilities"`
	Graph             *depgraph.Graph    `json:"graph,omitempty"`
	// HasInstallScripts reports npm lifecycle scripts in the resolved set.
	HasInstallScripts bool `json:"has_install_scripts,omitempty"`
	// PackageOnly evaluates a single package identity/artifact. Dependency-graph
	// completeness is not required because no graph was collected; install planning
	// always evaluates the graph.
	PackageOnly bool `json:"package_only,omitempty"`
	// LookupError is a classified registry failure (PACKAGE_NOT_FOUND and friends).
	LookupError string `json:"lookup_error,omitempty"`
}

// Failure is one policy violation with stable evidence.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Decision is the deterministic policy outcome.
type Decision struct {
	Allowed       bool              `json:"allowed"`
	PrimaryReason string            `json:"primary_reason"`
	ReasonCodes   []string          `json:"reason_codes"`
	Failures      []Failure         `json:"failures,omitempty"`
	Typosquat     *typosquat.Report `json:"typosquat,omitempty"`
	PolicyVersion string            `json:"policy_version"`
	PolicyDigest  string            `json:"policy_digest"`
	EvaluatedAt   string            `json:"evaluated_at"`
	Explanation   string            `json:"explanation"`
}

// Engine is a compiled, immutable policy.
type Engine struct {
	policy       Policy
	policyDigest string
	ecosystems   map[string]struct{}
	registries   map[string]struct{}
	hosts        map[string]struct{}
	allow        map[string]struct{}
	deny         map[string]struct{}
	sources      map[string]struct{}
	maxSeverity  int
}

// New compiles a policy. The policy must already be validated or valid defaults must apply.
func New(p Policy) (*Engine, error) {
	if p.SchemaVersion == 0 {
		p = DefaultPolicy()
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	e := &Engine{
		policy:       p,
		policyDigest: digest,
		ecosystems:   set(p.Ecosystems),
		registries:   set(p.Registries),
		hosts:        set(lowerAll(p.RegistryHosts)),
		allow:        set(normalizePackageList(p.PackageAllowlist)),
		deny:         set(normalizePackageList(p.PackageDenylist)),
		sources:      set(p.AllowedSources),
		maxSeverity:  vuln.Rank(p.Vulnerabilities.MaxSeverity),
	}
	return e, nil
}

// PolicyVersion returns the configured policy version.
func (e *Engine) PolicyVersion() string { return e.policy.PolicyVersion }

// PolicyDigest returns the canonical policy digest.
func (e *Engine) PolicyDigest() string { return e.policyDigest }

// Policy returns a copy of the compiled policy.
func (e *Engine) Policy() Policy { return e.policy }

// Evaluate returns the deterministic decision for a candidate.
func (e *Engine) Evaluate(c Candidate, now time.Time) Decision {
	now = now.UTC()
	dec := Decision{
		PolicyVersion: e.policy.PolicyVersion,
		PolicyDigest:  e.policyDigest,
		EvaluatedAt:   now.Format(time.RFC3339Nano),
		ReasonCodes:   []string{},
	}
	fail := func(code, msg string) {
		dec.Failures = append(dec.Failures, Failure{Code: code, Message: msg})
	}
	id := c.Identity
	if id.Ecosystem == "" || id.CanonicalName == "" {
		fail(CodeIdentityAmbiguous, "package identity is incomplete")
		return e.finish(dec)
	}
	tsRep := typosquat.Evaluate(id.Ecosystem, id.CanonicalName, typosquat.Options{})
	dec.Typosquat = &tsRep
	if e.policy.DenyHighTyposquat && tsRep.RiskLevel == typosquat.RiskHigh && !containsNormalized(e.allow, id.CanonicalName) && !func() bool { _, ok := e.allow[id.Ecosystem+":"+id.CanonicalName]; return ok }() {
		fail(CodeSuspectedTyposquat, tsRep.Explanation)
	}
	if _, ok := e.ecosystems[id.Ecosystem]; !ok {
		fail(CodeEcosystemDenied, "ecosystem "+id.Ecosystem+" is not approved")
	}
	if _, ok := e.registries[id.RegistryID]; !ok {
		fail(CodeRegistryDenied, "registry "+id.RegistryID+" is not approved")
	}
	if id.RegistryURL != "" {
		host := hostOf(id.RegistryURL)
		if _, ok := e.hosts[host]; !ok {
			fail(CodeRegistryDenied, "registry host "+host+" is not approved")
		}
	}
	key := id.Ecosystem + ":" + id.CanonicalName
	if _, denied := e.deny[key]; denied || containsNormalized(e.deny, id.CanonicalName) {
		fail(CodePackageDenied, "package "+key+" is explicitly denied")
	}
	allowlisted := false
	if _, ok := e.allow[key]; ok {
		allowlisted = true
		dec.ReasonCodes = append(dec.ReasonCodes, CodeExplicitlyAllowed)
	} else if containsNormalized(e.allow, id.CanonicalName) {
		allowlisted = true
		dec.ReasonCodes = append(dec.ReasonCodes, CodeExplicitlyAllowed)
	}

	if id.ConstraintKind != pkgid.ConstraintExact || id.ExactVersion == "" {
		fail(CodeConstraintUnsupported, fmt.Sprintf("constraint %q is not an exact version (kind %s)", id.RequestedConstraint, id.ConstraintKind))
	}
	if id.SourceKind != pkgid.SourceRegistry {
		fail(CodeDependencySourceDenied, fmt.Sprintf("source %s is not an approved registry source", id.SourceKind))
	}

	if c.LookupError != "" {
		switch c.LookupError {
		case CodePackageNotFound, CodeVersionNotFound, CodeRegistryUnavailable, CodeMetadataIncomplete:
			fail(c.LookupError, "registry lookup classified as "+c.LookupError)
		default:
			fail(CodeVerificationRequired, "registry lookup failed: "+c.LookupError)
		}
	}
	if !c.MetadataPresent {
		fail(CodeVerificationRequired, "complete registry metadata was not obtained")
	}
	if e.policy.MaxMetadataAgeSeconds > 0 && c.MetadataPresent {
		if c.MetadataFetchedAt.IsZero() {
			fail(CodeMetadataStale, "metadata retrieval time is unknown")
		} else if now.Sub(c.MetadataFetchedAt.UTC()) > time.Duration(e.policy.MaxMetadataAgeSeconds)*time.Second {
			fail(CodeMetadataStale, fmt.Sprintf("metadata is older than %d seconds", e.policy.MaxMetadataAgeSeconds))
		}
	}

	ageRequired := !(allowlisted && e.policy.AllowlistBypassesAge)
	if ageRequired && e.policy.MinPackageAgeDays > 0 {
		if c.PackageAgeDays == nil {
			fail(CodeMetadataIncomplete, "package age is unknown")
		} else if *c.PackageAgeDays < e.policy.MinPackageAgeDays {
			fail(CodePackageAgeFailed, fmt.Sprintf("package age %d days is below minimum %d", *c.PackageAgeDays, e.policy.MinPackageAgeDays))
		}
	}
	if ageRequired && e.policy.MinVersionAgeDays > 0 {
		if c.VersionAgeDays == nil {
			fail(CodeMetadataIncomplete, "version age is unknown")
		} else if *c.VersionAgeDays < e.policy.MinVersionAgeDays {
			fail(CodeVersionAgeFailed, fmt.Sprintf("version age %d days is below minimum %d", *c.VersionAgeDays, e.policy.MinVersionAgeDays))
		}
	}

	verifiedArtifacts := 0
	for _, a := range c.Artifacts {
		if a.VerifiedDigest == "" {
			continue
		}
		for _, d := range a.DeclaredDigests {
			if d.String() == a.VerifiedDigest {
				verifiedArtifacts++
				break
			}
		}
	}
	if e.policy.RequireArtifactDigest {
		switch {
		case len(c.Artifacts) == 0:
			fail(CodeArtifactMissing, "no artifact metadata is available")
		case verifiedArtifacts == 0:
			fail(CodeArtifactDigestMismatch, "no artifact digest was verified against registry-declared metadata")
		}
	}

	if e.policy.RequireProvenance {
		if c.Provenance.Status != provenance.StatusVerified || !c.Provenance.Verified {
			code := CodeProvenanceRequired
			if c.Provenance.Status == provenance.StatusSubjectMismatch {
				code = CodeArtifactDigestMismatch
			}
			fail(code, "verified provenance is required but status is "+string(c.Provenance.Status))
		}
	}

	if e.policy.Vulnerabilities.RequireProvider {
		switch c.Vulnerabilities.Status {
		case vuln.StatusUnavailable:
			fail(CodeVulnerabilityUnavailable, "vulnerability provider is unavailable")
		case vuln.StatusIncomplete:
			fail(CodeVulnerabilityUnavailable, "vulnerability information is incomplete")
		}
	}
	if c.Vulnerabilities.Status == vuln.StatusFound {
		active := c.Vulnerabilities.ActiveCount()
		if e.policy.Vulnerabilities.DenyAny && active > 0 {
			fail(CodeVulnerabilityFailed, fmt.Sprintf("%d non-withdrawn advisory record(s) found", active))
		}
		for _, a := range c.Vulnerabilities.Advisories {
			if a.Withdrawn {
				continue
			}
			rank := vuln.Rank(a.Severity)
			if rank == 0 && !e.policy.Vulnerabilities.AllowUnknownSeverity {
				fail(CodeVulnerabilityFailed, "advisory "+a.ID+" has no stated severity")
				continue
			}
			if e.maxSeverity > 0 && rank > e.maxSeverity {
				fail(CodeVulnerabilityFailed, fmt.Sprintf("advisory %s severity %s exceeds maximum %s", a.ID, a.Severity, e.policy.Vulnerabilities.MaxSeverity))
			}
		}
	}

	if c.Graph != nil {
		g := c.Graph
		if e.policy.MaxDependencyCount > 0 && len(g.Nodes) > e.policy.MaxDependencyCount {
			fail(CodeDependencyGraphTooLarge, fmt.Sprintf("%d dependencies exceed maximum %d", len(g.Nodes), e.policy.MaxDependencyCount))
		}
		if e.policy.MaxDependencyDepth > 0 && g.MaxDepth > e.policy.MaxDependencyDepth {
			fail(CodeDependencyDepthExceeded, fmt.Sprintf("depth %d exceeds maximum %d", g.MaxDepth, e.policy.MaxDependencyDepth))
		}
		if e.policy.RequireCompleteClosure && !g.Completeness.ClosureEstablished {
			fail(CodeDependencyGraphIncomplete, "dependency closure is not established: "+g.Completeness.Reason)
		}
		sources := make(map[string]struct{}, len(g.Nodes))
		for _, n := range g.Nodes {
			sources[string(n.Source)] = struct{}{}
			if n.HasInstallScript {
				c.HasInstallScripts = true
			}
		}
		names := make([]string, 0, len(sources))
		for s := range sources {
			names = append(names, s)
		}
		sort.Strings(names)
		for _, s := range names {
			if _, ok := e.sources[strings.ToLower(s)]; !ok {
				fail(CodeDependencySourceDenied, "dependency source "+s+" is not approved")
			}
		}
	} else if e.policy.RequireCompleteClosure && !c.PackageOnly {
		fail(CodeDependencyGraphIncomplete, "no dependency graph was supplied")
	}

	if c.HasInstallScripts && !e.policy.AllowInstallScripts {
		fail(CodeInstallScriptProhibited, "resolved dependency set contains install lifecycle scripts")
	}
	return e.finish(dec)
}

// EvaluateGraph applies dependency-graph rules (ecosystems, denylist, closure, bounds,
// sources and install scripts) to a parsed lockfile. Registry metadata is not consulted.
func (e *Engine) EvaluateGraph(g *depgraph.Graph, now time.Time) Decision {
	dec := Decision{
		PolicyVersion: e.policy.PolicyVersion,
		PolicyDigest:  e.policyDigest,
		EvaluatedAt:   now.UTC().Format(time.RFC3339Nano),
		ReasonCodes:   []string{},
	}
	fail := func(code, msg string) {
		dec.Failures = append(dec.Failures, Failure{Code: code, Message: msg})
	}
	if g == nil {
		fail(CodeDependencyGraphIncomplete, "no dependency graph was supplied")
		return e.finish(dec)
	}
	if g.Ecosystem != "" {
		if _, ok := e.ecosystems[strings.ToLower(strings.TrimSpace(g.Ecosystem))]; !ok {
			fail(CodeEcosystemDenied, "ecosystem "+g.Ecosystem+" is not approved")
		}
	}
	if e.policy.MaxDependencyCount > 0 && len(g.Nodes) > e.policy.MaxDependencyCount {
		fail(CodeDependencyGraphTooLarge, fmt.Sprintf("%d dependencies exceed maximum %d", len(g.Nodes), e.policy.MaxDependencyCount))
	}
	if e.policy.MaxDependencyDepth > 0 && g.MaxDepth > e.policy.MaxDependencyDepth {
		fail(CodeDependencyDepthExceeded, fmt.Sprintf("depth %d exceeds maximum %d", g.MaxDepth, e.policy.MaxDependencyDepth))
	}
	if e.policy.RequireCompleteClosure && !g.Completeness.ClosureEstablished {
		fail(CodeDependencyGraphIncomplete, "dependency closure is not established: "+g.Completeness.Reason)
	}
	e.checkGraphNodes(g, fail)
	return e.finish(dec)
}

// EvaluatePlanMeta evaluates an immutable installation plan's verified evidence and graph
// against every mandatory policy requirement (ecosystem, denylist, closure/pinned set,
// artifact digests, provenance, install scripts, dependency sources, and vulnerability provider).
func (e *Engine) EvaluatePlanMeta(
	ecosystem string,
	rootID pkgid.Identity,
	g *depgraph.Graph,
	artifactVerified bool,
	closureOrPinned bool,
	provStatus string,
	vulnStatus string,
	now time.Time,
) Decision {
	dec := Decision{
		PolicyVersion: e.policy.PolicyVersion,
		PolicyDigest:  e.policyDigest,
		EvaluatedAt:   now.UTC().Format(time.RFC3339Nano),
		ReasonCodes:   []string{},
	}
	fail := func(code, msg string) {
		dec.Failures = append(dec.Failures, Failure{Code: code, Message: msg})
	}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	if _, ok := e.ecosystems[eco]; !ok {
		fail(CodeEcosystemDenied, "ecosystem "+ecosystem+" is not approved")
	}
	if rootID.CanonicalName != "" {
		rKey := eco + ":" + strings.ToLower(rootID.CanonicalName)
		if _, denied := e.deny[rKey]; denied || containsNormalized(e.deny, rootID.CanonicalName) {
			fail(CodePackageDenied, "root package "+rKey+" is explicitly denied")
		}
	}
	if g == nil || len(g.Nodes) == 0 {
		fail(CodeDependencyGraphIncomplete, "no dependency graph nodes were supplied")
	} else {
		if e.policy.MaxDependencyCount > 0 && len(g.Nodes) > e.policy.MaxDependencyCount {
			fail(CodeDependencyGraphTooLarge, fmt.Sprintf("%d dependencies exceed maximum %d", len(g.Nodes), e.policy.MaxDependencyCount))
		}
		if e.policy.MaxDependencyDepth > 0 && g.MaxDepth > e.policy.MaxDependencyDepth {
			fail(CodeDependencyDepthExceeded, fmt.Sprintf("depth %d exceeds maximum %d", g.MaxDepth, e.policy.MaxDependencyDepth))
		}
		e.checkGraphNodes(g, fail)
	}
	if e.policy.RequireCompleteClosure && !closureOrPinned {
		fail(CodeDependencyGraphIncomplete, "neither complete dependency closure nor complete pinned set is established")
	}
	if e.policy.RequireArtifactDigest && !artifactVerified {
		fail(CodeArtifactDigestMismatch, "verified artifact digests are required by policy")
	}
	if e.policy.RequireProvenance && provStatus != string(provenance.StatusVerified) {
		code := CodeProvenanceRequired
		if provStatus == string(provenance.StatusSubjectMismatch) {
			code = CodeArtifactDigestMismatch
		}
		fail(code, "verified provenance is required by policy but plan provenance_status is "+provStatus)
	}
	if e.policy.Vulnerabilities.RequireProvider {
		if vulnStatus == string(vuln.StatusUnavailable) || vulnStatus == string(vuln.StatusIncomplete) || strings.TrimSpace(vulnStatus) == "" {
			fail(CodeVulnerabilityUnavailable, "vulnerability provider verification is required by policy")
		}
	}
	return e.finish(dec)
}

func (e *Engine) checkGraphNodes(g *depgraph.Graph, fail func(code, msg string)) {
	sources := make(map[string]struct{}, len(g.Nodes))
	scripts := false
	seenDenied := make(map[string]struct{})
	for _, n := range g.Nodes {
		nEco := strings.ToLower(strings.TrimSpace(n.Ecosystem))
		if nEco == "" {
			nEco = strings.ToLower(strings.TrimSpace(g.Ecosystem))
		}
		canon := strings.ToLower(strings.TrimSpace(n.Name))
		if parsed, perr := pkgid.Parse(nEco, n.Name+"@"+n.Version, pkgid.Options{}); perr == nil && parsed.CanonicalName != "" {
			canon = parsed.CanonicalName
		} else if nEco == pkgid.EcosystemPyPI {
			if parsedPy, perr2 := pkgid.Parse(nEco, n.Name+"=="+n.Version, pkgid.Options{}); perr2 == nil && parsedPy.CanonicalName != "" {
				canon = parsedPy.CanonicalName
			}
		}
		key := nEco + ":" + canon
		if _, denied := e.deny[key]; denied || containsNormalized(e.deny, canon) {
			if _, dup := seenDenied[key]; !dup {
				seenDenied[key] = struct{}{}
				fail(CodePackageDenied, "package "+key+" is explicitly denied")
			}
		}
		sources[string(n.Source)] = struct{}{}
		if n.HasInstallScript {
			scripts = true
		}
	}
	names := make([]string, 0, len(sources))
	for s := range sources {
		names = append(names, s)
	}
	sort.Strings(names)
	for _, s := range names {
		if _, ok := e.sources[strings.ToLower(s)]; !ok {
			fail(CodeDependencySourceDenied, "dependency source "+s+" is not approved")
		}
	}
	if scripts && !e.policy.AllowInstallScripts {
		fail(CodeInstallScriptProhibited, "resolved dependency set contains install lifecycle scripts")
	}
}

func (e *Engine) finish(dec Decision) Decision {
	if len(dec.Failures) == 0 {
		dec.Allowed = true
		dec.PrimaryReason = CodePolicyChecksSatisfied
		dec.ReasonCodes = append(dec.ReasonCodes, CodePolicyChecksSatisfied)
		dec.Explanation = "all mandatory supply-chain requirements were satisfied"
		return dec
	}
	dec.Allowed = false
	dec.PrimaryReason = dec.Failures[0].Code
	seen := make(map[string]struct{}, len(dec.ReasonCodes))
	codes := make([]string, 0, len(dec.ReasonCodes)+len(dec.Failures))
	for _, c := range dec.ReasonCodes {
		if _, ok := seen[c]; !ok {
			seen[c] = struct{}{}
			codes = append(codes, c)
		}
	}
	for _, f := range dec.Failures {
		if _, ok := seen[f.Code]; !ok {
			seen[f.Code] = struct{}{}
			codes = append(codes, f.Code)
		}
	}
	dec.ReasonCodes = codes
	var parts []string
	for _, f := range dec.Failures {
		parts = append(parts, f.Code+": "+f.Message)
	}
	dec.Explanation = strings.Join(parts, "; ")
	return dec
}

func normalizePackageList(list []string) []string {
	out := make([]string, 0, len(list)*2)
	for _, raw := range list {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" {
			continue
		}
		out = append(out, entry)
		if i := strings.IndexByte(entry, ':'); i > 0 {
			out = append(out, entry[i+1:])
		}
	}
	return out
}

func containsNormalized(set map[string]struct{}, name string) bool {
	_, ok := set[strings.ToLower(name)]
	return ok
}

func set(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		if norm := strings.ToLower(strings.TrimSpace(v)); norm != "" {
			out[norm] = struct{}{}
		}
	}
	return out
}

func lowerAll(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, strings.ToLower(strings.TrimSpace(v)))
	}
	return out
}

func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	if i := strings.Index(raw, ":"); i >= 0 {
		raw = raw[:i]
	}
	return strings.ToLower(raw)
}
