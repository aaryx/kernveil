// Package supplychain implements KERNVEIL's deterministic, non-installing slopsquatting gatekeeper.
//
// Mission 01 corrects the age semantics: "package age" is measured from the package's
// first known release, while "version age" is measured from the resolved version's own
// release timestamp. The two thresholds are configured and reported independently.
//
// Note: this phase still does not intercept pip/npm, resolve dependencies, or verify
// artifact digests/provenance. Those remain Mission 02 scope.
package supplychain

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/registry"
	"github.com/kernveil/kernveil/internal/typosquat"
)

const (
	StatusExplicitlyDenied        = "PACKAGE_EXPLICITLY_DENIED"
	StatusExplicitlyAllowed       = "PACKAGE_EXPLICITLY_ALLOWED"
	StatusPackageNotFound         = "PACKAGE_NOT_FOUND"
	StatusVersionNotFound         = "VERSION_NOT_FOUND"
	StatusRegistryUnavailable     = "REGISTRY_UNAVAILABLE"
	StatusRegistryResponseInvalid = "REGISTRY_RESPONSE_INVALID"
	StatusMetadataIncomplete      = "METADATA_INCOMPLETE"
	// StatusPackageTooRecent: the package's first known release is below the threshold.
	StatusPackageTooRecent = "PACKAGE_TOO_RECENT"
	// StatusVersionTooRecent: the resolved version's own release is below its threshold.
	StatusVersionTooRecent = "VERSION_TOO_RECENT"
	StatusPolicySatisfied  = "POLICY_CHECKS_SATISFIED"
	StatusInvalidRequest   = "INVALID_PACKAGE_REQUEST"

	// AgeBasisPackageCreation is the primary package-age measurement.
	AgeBasisPackageCreation = "PACKAGE_CREATION_TIMESTAMP"
	// AgeBasisVersionFallback is used only when creation metadata is unavailable; the
	// version timestamp is always >= creation, so this measurement is never more
	// permissive than the true package age.
	AgeBasisVersionFallback = "VERSION_TIMESTAMP_CONSERVATIVE_FALLBACK"
	// AgeBasisVersionRelease is the version-age measurement.
	AgeBasisVersionRelease = "VERSION_RELEASE_TIMESTAMP"
)

// CheckResult captures deterministic evidence and policy outcome for a package metadata check.
type CheckResult struct {
	Allowed       bool   `json:"allowed"`
	Status        string `json:"status"`
	Ecosystem     string `json:"ecosystem"`
	RequestedName string `json:"requested_name"`
	CanonicalName string `json:"canonical_name"`
	RequestedVer  string `json:"requested_version,omitempty"`
	ResolvedVer   string `json:"resolved_version,omitempty"`
	// AgeDays is retained for compatibility and reports the package-age measurement.
	AgeDays           *int                      `json:"age_days,omitempty"`
	AgeBasis          string                    `json:"age_basis,omitempty"`
	VersionAgeDays    *int                      `json:"version_age_days,omitempty"`
	VersionAgeBasis   string                    `json:"version_age_basis,omitempty"`
	MinAgeDays        int                       `json:"min_age_days"`
	MinVersionAgeDays int                       `json:"min_version_age_days"`
	Metadata          *registry.PackageMetadata `json:"metadata,omitempty"`
	Typosquat         *typosquat.Report         `json:"typosquat,omitempty"`
	Explanation       string                    `json:"explanation"`
	TrustDisclaimer   string                    `json:"trust_disclaimer"`
}

// Checker evaluates PyPI and npm package existence, age thresholds, and allow/deny lists.
type Checker struct {
	cfg     config.SupplyChainConfig
	clients map[string]registry.Client
	now     func() time.Time
}

// NewChecker creates a deterministic package policy checker with optional clock injection.
func NewChecker(cfg config.SupplyChainConfig, now func() time.Time, clients ...registry.Client) *Checker {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	cm := make(map[string]registry.Client, len(clients))
	for _, c := range clients {
		if c != nil {
			cm[c.Ecosystem()] = c
		}
	}
	return &Checker{cfg: cfg, clients: cm, now: now}
}

// Evaluate checks a package without downloading, installing, or executing code.
// Precedence: invalid identifier -> DENY; explicit denylist -> DENY; registry errors -> deny;
// explicit allowlist -> ALLOW; incomplete metadata -> DENY; package age -> DENY;
// version age -> DENY; else satisfied.
func (c *Checker) Evaluate(ctx context.Context, ecosystem, name, version string) CheckResult {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	disclaimer := "Metadata check only (does not intercept pip/npm or verify artifact digests/provenance). Package age never proves trustworthiness."

	base := CheckResult{
		Ecosystem:         eco,
		RequestedName:     name,
		RequestedVer:      version,
		MinAgeDays:        c.cfg.MinPackageAgeDays,
		MinVersionAgeDays: c.cfg.MinVersionAgeDays,
		TrustDisclaimer:   disclaimer,
	}

	canon, err := registry.NormalizePackageName(eco, name)
	if err != nil {
		base.Status = StatusInvalidRequest
		base.Explanation = err.Error()
		return base
	}
	base.CanonicalName = canon

	tsRep := typosquat.Evaluate(eco, canon, typosquat.Options{ApprovedNames: c.approvedForEco(eco)})
	base.Typosquat = &tsRep

	if c.isDenied(eco, canon) {
		base.Status = StatusExplicitlyDenied
		base.Explanation = fmt.Sprintf("package %q is explicitly prohibited by denylist", canon)
		return base
	}

	client, ok := c.clients[eco]
	if !ok {
		base.Status = StatusRegistryUnavailable
		base.Explanation = fmt.Sprintf("no registry client configured for %q", eco)
		return base
	}

	meta, err := client.FetchMetadata(ctx, canon, version)
	if err != nil {
		base.Status = classifyFetchError(err)
		base.Metadata = &meta
		base.Explanation = err.Error()
		return base
	}
	base.Metadata = &meta
	base.ResolvedVer = meta.ResolvedVer

	if c.isAllowed(eco, canon) {
		base.Allowed = true
		base.Status = StatusExplicitlyAllowed
		base.Explanation = fmt.Sprintf("package %q exists in %s and is explicitly allowlisted", canon, eco)
		return base
	}

	// Package age: prefer first-known release; fall back to the resolved version
	// timestamp, which can only make the measurement stricter.
	now := c.now().UTC()
	if c.cfg.MinPackageAgeDays > 0 {
		created := meta.PackageCreatedAtUTC
		basis := AgeBasisPackageCreation
		if created == nil {
			created = meta.VersionPublishedAtUTC
			basis = AgeBasisVersionFallback
		}
		if created == nil {
			base.Status = StatusMetadataIncomplete
			base.Explanation = "registry metadata lacked any release timestamp; failing closed rather than treating unknown package age as trusted"
			return base
		}
		age := ageDays(now, *created)
		base.AgeDays = &age
		base.AgeBasis = basis
		if age < c.cfg.MinPackageAgeDays {
			base.Status = StatusPackageTooRecent
			base.Explanation = fmt.Sprintf("package first-release age (%d days, basis %s) is below required minimum_package_age_days (%d days)",
				age, basis, c.cfg.MinPackageAgeDays)
			return base
		}
	}

	// Version age: strictly the resolved version's own release timestamp.
	if c.cfg.MinVersionAgeDays > 0 {
		if meta.VersionPublishedAtUTC == nil {
			base.Status = StatusMetadataIncomplete
			base.Explanation = "registry metadata lacked the resolved version release timestamp; failing closed for min_version_age_days"
			return base
		}
		vAge := ageDays(now, *meta.VersionPublishedAtUTC)
		base.VersionAgeDays = &vAge
		base.VersionAgeBasis = AgeBasisVersionRelease
		if vAge < c.cfg.MinVersionAgeDays {
			base.Status = StatusVersionTooRecent
			base.Explanation = fmt.Sprintf("resolved version %q release age (%d days) is below required min_version_age_days (%d days)",
				meta.ResolvedVer, vAge, c.cfg.MinVersionAgeDays)
			return base
		}
	}

	base.Allowed = true
	base.Status = StatusPolicySatisfied
	if base.AgeDays != nil {
		base.Explanation = fmt.Sprintf("package %q exists; package age (%d days, basis %s) meets minimum %d days",
			canon, *base.AgeDays, base.AgeBasis, c.cfg.MinPackageAgeDays)
	} else {
		base.Explanation = fmt.Sprintf("package %q exists and no age threshold was configured", canon)
	}
	if base.VersionAgeDays != nil {
		base.Explanation += fmt.Sprintf("; version %q age (%d days) meets minimum %d days",
			meta.ResolvedVer, *base.VersionAgeDays, c.cfg.MinVersionAgeDays)
	}
	return base
}

func ageDays(now, ts time.Time) int {
	age := int(now.Sub(ts) / (24 * time.Hour))
	if age < 0 {
		// A future timestamp is not evidence of age; treat it as the most restrictive value.
		return 0
	}
	return age
}

func classifyFetchError(err error) string {
	switch {
	case errors.Is(err, registry.ErrPackageNotFound):
		return StatusPackageNotFound
	case errors.Is(err, registry.ErrVersionNotFound):
		return StatusVersionNotFound
	case errors.Is(err, registry.ErrInvalidResponse), errors.Is(err, registry.ErrRedirectBlocked):
		return StatusRegistryResponseInvalid
	default:
		return StatusRegistryUnavailable
	}
}

func (c *Checker) isDenied(eco, canon string) bool {
	var list []string
	if eco == registry.EcosystemPyPI {
		list = c.cfg.PyPIDenylist
	} else {
		list = c.cfg.NPMDenylist
	}
	return containsNormalized(eco, list, canon)
}

func (c *Checker) isAllowed(eco, canon string) bool {
	var list []string
	if eco == registry.EcosystemPyPI {
		list = c.cfg.PyPIAllowlist
	} else {
		list = c.cfg.NPMAllowlist
	}
	return containsNormalized(eco, list, canon)
}

func (c *Checker) approvedForEco(eco string) []string {
	if eco == registry.EcosystemPyPI {
		return c.cfg.PyPIAllowlist
	}
	return c.cfg.NPMAllowlist
}

func containsNormalized(eco string, list []string, target string) bool {
	for _, item := range list {
		if norm, err := registry.NormalizePackageName(eco, item); err == nil && norm == target {
			return true
		}
	}
	return false
}
