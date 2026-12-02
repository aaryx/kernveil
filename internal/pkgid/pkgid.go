// Package pkgid implements KERNVEIL's ecosystem-aware package identity model.
//
// The model deliberately separates what the user asked for (RequestedName /
// RequestedConstraint) from the canonical identity that authorization is bound to
// (CanonicalName / ExactVersion / RegistryID). Unsupported version syntaxes are
// classified, never approximated: exact pinned versions are supported, and every
// range, dist-tag, VCS, URL or workspace reference is marked unsupported so that
// the policy engine can fail closed instead of pretending to resolve it.
//
// PyPI identity uses PEP 503 normalization (lowercase, runs of [-_.] -> '-').
// npm identity uses npm's name grammar and preserves scope; PyPI rules are never
// applied to npm names or vice versa.
package pkgid

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/kernveil/kernveil/internal/registry"
)

// EcosystemPyPI and EcosystemNPM are the package ecosystems modelled in Mission 02.
const (
	EcosystemPyPI = registry.EcosystemPyPI
	EcosystemNPM  = registry.EcosystemNPM
)

// SourceKind classifies where a dependency reference would be obtained from.
type SourceKind string

const (
	SourceRegistry        SourceKind = "REGISTRY"
	SourceLocalArchive    SourceKind = "LOCAL_ARCHIVE"
	SourceLocalDirectory  SourceKind = "LOCAL_DIRECTORY"
	SourceGit             SourceKind = "GIT"
	SourceDirectURL       SourceKind = "DIRECT_URL"
	SourceAlias           SourceKind = "ALIAS"
	SourceWorkspace       SourceKind = "WORKSPACE"
	SourceEditable        SourceKind = "EDITABLE"
	SourceUnsupportedKind SourceKind = "UNSUPPORTED"
)

// ConstraintKind classifies a version requirement.
type ConstraintKind string

const (
	// ConstraintExact is an exact, fully specified version pin.
	ConstraintExact ConstraintKind = "EXACT"
	// ConstraintNone means no version was requested. It is NOT "latest is approved".
	ConstraintNone ConstraintKind = "NONE"
	// ConstraintRangeUnsupported covers ranges and partial versions. KERNVEIL does
	// not resolve these; policy must deny them under a strict profile.
	ConstraintRangeUnsupported ConstraintKind = "RANGE_UNSUPPORTED"
	// ConstraintDistTagUnsupported covers npm dist-tags such as "latest" or "next".
	ConstraintDistTagUnsupported ConstraintKind = "DIST_TAG_UNSUPPORTED"
	// ConstraintDirectReferenceUnsupported covers VCS/URL/path references whose
	// content identity is not bound by a registry digest.
	ConstraintDirectReferenceUnsupported ConstraintKind = "DIRECT_REFERENCE_UNSUPPORTED"
)

var (
	ErrEmptyReference    = errors.New("empty package reference")
	ErrUnknownEcosystem  = errors.New("unsupported package ecosystem")
	ErrInvalidVersion    = errors.New("invalid exact version")
	ErrUnknownRegistry   = errors.New("unknown registry identity")
	ErrAmbiguousIdentity = errors.New("ambiguous package identity")
)

// Known registry identifiers. A registry identity is an explicit authorization
// input, never a value supplied by package metadata.
const (
	RegistryPyPI = "pypi"
	RegistryNPM  = "npm"
)

// Identity is the canonical, authorization-bound package identity.
type Identity struct {
	Ecosystem string `json:"ecosystem"`
	// RequestedName is the exact string supplied by the caller (unmodified).
	RequestedName string `json:"requested_name"`
	// CanonicalName is the ecosystem-normalized name used for registry lookup.
	CanonicalName string `json:"canonical_name"`
	// RequestedConstraint is the raw version requirement, if any.
	RequestedConstraint string         `json:"requested_constraint,omitempty"`
	ConstraintKind      ConstraintKind `json:"constraint_kind"`
	// ExactVersion is set only when ConstraintKind is EXACT.
	ExactVersion string     `json:"exact_version,omitempty"`
	SourceKind   SourceKind `json:"source_kind"`
	// RegistryID/RegistryURL bind the approved registry destination.
	RegistryID  string `json:"registry_id"`
	RegistryURL string `json:"registry_url"`
	// Original is the original reference string, retained for evidence.
	Original string `json:"original"`
}

// Options configures identity parsing.
type Options struct {
	// RegistryID defaults to the ecosystem's public registry identifier.
	RegistryID string
	// RegistryURL overrides the registry destination. It is only honored when
	// AllowCustomRegistry is true, so package references cannot silently retarget
	// metadata retrieval.
	RegistryURL string
	// AllowCustomRegistry permits an explicitly configured private registry.
	AllowCustomRegistry bool
}

// Parse resolves an ecosystem-specific package reference into a canonical identity.
func Parse(ecosystem, spec string, opts Options) (Identity, error) {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	if eco != EcosystemPyPI && eco != EcosystemNPM {
		return Identity{}, fmt.Errorf("%w: %q", ErrUnknownEcosystem, ecosystem)
	}
	original := spec
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" || len(trimmed) > 512 {
		return Identity{}, ErrEmptyReference
	}
	if strings.ContainsAny(trimmed, "\r\n\t\x00") {
		return Identity{}, fmt.Errorf("%w: control characters in reference", ErrAmbiguousIdentity)
	}

	registryID := strings.TrimSpace(opts.RegistryID)
	if registryID == "" {
		registryID = eco
	}
	registryURL, err := resolveRegistry(eco, registryID, opts)
	if err != nil {
		return Identity{}, err
	}

	id := Identity{
		Ecosystem:     eco,
		RequestedName: trimmed,
		SourceKind:    SourceRegistry,
		RegistryID:    registryID,
		RegistryURL:   registryURL,
		Original:      original,
	}

	if eco == EcosystemPyPI {
		if err := parsePyPI(&id, trimmed); err != nil {
			return Identity{}, err
		}
	} else {
		if err := parseNPM(&id, trimmed); err != nil {
			return Identity{}, err
		}
	}

	if id.CanonicalName == "" {
		return Identity{}, fmt.Errorf("%w: %q", ErrAmbiguousIdentity, original)
	}
	return id, nil
}

func resolveRegistry(eco, registryID string, opts Options) (string, error) {
	if !opts.AllowCustomRegistry {
		if registryID != eco {
			return "", fmt.Errorf("%w: %q (public registry for %s is %q)", ErrUnknownRegistry, registryID, eco, eco)
		}
		switch eco {
		case EcosystemPyPI:
			return registry.DefaultPyPIBaseURL, nil
		default:
			return registry.DefaultNPMBaseURL, nil
		}
	}
	raw := strings.TrimSpace(opts.RegistryURL)
	if raw == "" {
		return "", fmt.Errorf("%w: custom registry requires an explicit URL", ErrUnknownRegistry)
	}
	if registryID == "" {
		return "", fmt.Errorf("%w: custom registry requires an explicit identifier", ErrUnknownRegistry)
	}
	return raw, nil
}

func parseNPM(id *Identity, spec string) error {
	name, rest, hasConstraint := splitNPMReference(spec)
	canon, err := registry.NormalizePackageName(EcosystemNPM, name)
	if err != nil {
		return err
	}
	id.CanonicalName = canon
	if !hasConstraint {
		id.ConstraintKind = ConstraintNone
		return nil
	}
	id.RequestedConstraint = rest
	lower := strings.ToLower(rest)

	switch {
	case strings.HasPrefix(lower, "npm:"):
		id.SourceKind = SourceAlias
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		aliasName, aliasRest, aliasHas := splitNPMReference(rest[len("npm:"):])
		if _, err := registry.NormalizePackageName(EcosystemNPM, aliasName); err != nil {
			return err
		}
		if aliasHas {
			if v, err := NormalizeExactVersion(EcosystemNPM, aliasRest); err == nil {
				id.ExactVersion = v
			}
		}
		return nil
	case strings.HasPrefix(lower, "workspace:"):
		id.SourceKind = SourceWorkspace
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		return nil
	case strings.HasPrefix(lower, "file:"), strings.HasPrefix(lower, "link:"):
		if strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tar") {
			id.SourceKind = SourceLocalArchive
		} else {
			id.SourceKind = SourceLocalDirectory
		}
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		return nil
	case strings.HasPrefix(lower, "git+"), strings.HasPrefix(lower, "git:"),
		strings.HasPrefix(lower, "github:"), strings.HasPrefix(lower, "gitlab:"),
		strings.HasPrefix(lower, "bitbucket:"), strings.HasPrefix(lower, "ssh:"):
		id.SourceKind = SourceGit
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		return nil
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		id.SourceKind = SourceDirectURL
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		return nil
	}

	if v, err := NormalizeExactVersion(EcosystemNPM, rest); err == nil {
		id.ConstraintKind = ConstraintExact
		id.ExactVersion = v
		return nil
	}
	if looksLikeNPMRange(rest) {
		id.ConstraintKind = ConstraintRangeUnsupported
		return nil
	}
	// Anything beginning with a digit is a (possibly malformed) version expression,
	// never a dist-tag. It is classified unsupported so policy denies it.
	if rest[0] >= '0' && rest[0] <= '9' {
		id.ConstraintKind = ConstraintRangeUnsupported
		return nil
	}
	if !npmDistTagRegexp.MatchString(rest) {
		return fmt.Errorf("%w: unrecognized npm version reference %q", ErrAmbiguousIdentity, rest)
	}
	id.ConstraintKind = ConstraintDistTagUnsupported
	return nil
}

func parsePyPI(id *Identity, spec string) error {
	lower := strings.ToLower(spec)
	if lower == "-e" || strings.HasPrefix(lower, "-e ") || strings.HasPrefix(lower, "--editable") {
		id.SourceKind = SourceEditable
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		rest := strings.TrimSpace(spec)
		rest = strings.TrimPrefix(rest, "-e")
		rest = strings.TrimPrefix(rest, "--editable")
		rest = strings.TrimSpace(rest)
		// A local path/URL only: there is no registry identity to bind.
		id.CanonicalName = "editable:" + sanitizeLocalReference(rest)
		return nil
	}

	namePart := spec
	var constraint string
	if i := strings.Index(spec, " @ "); i > 0 {
		namePart = spec[:i]
		id.SourceKind = SourceDirectURL
		id.ConstraintKind = ConstraintDirectReferenceUnsupported
		id.RequestedConstraint = strings.TrimSpace(spec[i+3:])
	} else {
		namePart, constraint = splitPyPIName(spec)
	}
	namePart = strings.TrimSpace(namePart)
	// Strip extras: they do not change identity but must be syntactically valid.
	if i := strings.IndexByte(namePart, '['); i >= 0 {
		if !strings.HasSuffix(namePart, "]") {
			return fmt.Errorf("%w: unterminated extras", ErrAmbiguousIdentity)
		}
		extras := namePart[i+1 : len(namePart)-1]
		for _, e := range strings.Split(extras, ",") {
			e = strings.TrimSpace(e)
			if e == "" || strings.ContainsAny(e, "[]@ ;/\\") {
				return fmt.Errorf("%w: invalid extra %q", ErrAmbiguousIdentity, e)
			}
		}
		namePart = namePart[:i]
	}

	canon, err := registry.NormalizePackageName(EcosystemPyPI, namePart)
	if err != nil {
		return err
	}
	id.CanonicalName = canon
	if constraint == "" {
		if id.ConstraintKind == "" {
			id.ConstraintKind = ConstraintNone
		}
		return nil
	}
	id.RequestedConstraint = constraint
	if strings.ContainsAny(constraint, " \t;") {
		return fmt.Errorf("%w: unsupported requirement syntax %q", ErrAmbiguousIdentity, constraint)
	}

	op, version := splitPyPIOperator(constraint)
	switch op {
	case "==", "===":
		if strings.Contains(version, "*") {
			id.ConstraintKind = ConstraintRangeUnsupported
			return nil
		}
		v, err := NormalizeExactVersion(EcosystemPyPI, version)
		if err != nil {
			return err
		}
		id.ConstraintKind = ConstraintExact
		id.ExactVersion = v
		return nil
	case "!=", "<=", ">=", "<", ">", "~=":
		id.ConstraintKind = ConstraintRangeUnsupported
		return nil
	default:
		id.ConstraintKind = ConstraintRangeUnsupported
		return nil
	}
}

func splitPyPIOperator(constraint string) (string, string) {
	for _, op := range []string{"===", "==", "!=", "<=", ">=", "~=", "<", ">"} {
		if strings.HasPrefix(constraint, op) {
			return op, strings.TrimSpace(constraint[len(op):])
		}
	}
	return "", constraint
}

// splitPyPIName splits a PEP 508-ish requirement into its name and constraint.
func splitPyPIName(spec string) (string, string) {
	for i, r := range spec {
		switch r {
		case '<', '>', '=', '!', '~':
			return spec[:i], strings.TrimSpace(spec[i:])
		}
	}
	return spec, ""
}

func splitNPMReference(spec string) (name, rest string, hasConstraint bool) {
	if strings.HasPrefix(spec, "@") {
		if i := strings.Index(spec[1:], "@"); i >= 0 {
			return spec[:i+1], spec[i+2:], spec[i+2:] != ""
		}
		return spec, "", false
	}
	if i := strings.Index(spec, "@"); i > 0 {
		return spec[:i], spec[i+1:], spec[i+1:] != ""
	}
	return spec, "", false
}

func looksLikeNPMRange(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	for _, prefix := range []string{"^", "~", ">", "<", "=", "*", "x", "X"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	if strings.Contains(trimmed, "||") || strings.Contains(trimmed, " - ") || strings.Contains(trimmed, " ") {
		return true
	}
	// Partial versions (1, 1.2, 1.x) are ranges, never exact pins.
	if matched, _ := regexp.MatchString(`^[vV]?\d+(\.\d+)?(\.[xX*])?$`, trimmed); matched {
		return true
	}
	return false
}

var (
	pep440Regexp       = regexp.MustCompile(`(?i)^v?([1-9][0-9]*!)?(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*([._-]?(a|b|c|rc|alpha|beta|pre|preview)[0-9]*)?((\.post[0-9]+)|(-[0-9]+))?((\.dev[0-9]+))?(\+[a-z0-9]+(\.[a-z0-9]+)*)?$`)
	semverRegexp       = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	npmDistTagRegexp   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
	preSeparatorRegexp = regexp.MustCompile(`([0-9])[._-](a|b|rc)([0-9])`)
)

// NormalizeExactVersion validates an exact version and returns its canonical key.
//
// PyPI: syntax is validated against PEP 440 and normalized (lowercase, leading "v"
// removed, pre-release spellings canonicalized). It deliberately does NOT expand
// equivalence classes such as "1.0" == "1.0.0"; KERNVEIL matches registry keys
// exactly and treats a mismatch as VERSION_NOT_FOUND rather than guessing.
//
// npm: syntax is validated as SemVer 2.0.0 (build metadata allowed but excluded
// from the identity key, per SemVer precedence rules).
func NormalizeExactVersion(ecosystem, version string) (string, error) {
	v := strings.TrimSpace(version)
	if v == "" || len(v) > 128 {
		return "", ErrInvalidVersion
	}
	switch strings.ToLower(ecosystem) {
	case EcosystemPyPI:
		if !pep440Regexp.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not PEP 440 syntax", ErrInvalidVersion, version)
		}
		norm := strings.ToLower(v)
		norm = strings.TrimPrefix(norm, "v")
		norm = strings.ReplaceAll(norm, "alpha", "a")
		norm = strings.ReplaceAll(norm, "beta", "b")
		norm = strings.ReplaceAll(norm, "preview", "rc")
		norm = strings.ReplaceAll(norm, ".pre", "rc")
		norm = replaceStandaloneC(norm)
		norm = preSeparatorRegexp.ReplaceAllString(norm, `${1}${2}${3}`)
		norm = regexp.MustCompile(`-([0-9]+)$`).ReplaceAllString(norm, `.post$1`)
		if !pep440Regexp.MatchString(norm) {
			return "", fmt.Errorf("%w: %q is not canonicalizable PEP 440 syntax", ErrInvalidVersion, version)
		}
		return norm, nil
	case EcosystemNPM:
		if !semverRegexp.MatchString(v) {
			return "", fmt.Errorf("%w: %q is not SemVer syntax", ErrInvalidVersion, version)
		}
		if i := strings.IndexByte(v, '+'); i >= 0 {
			v = v[:i]
		}
		return strings.ToLower(v), nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnknownEcosystem, ecosystem)
	}
}

func replaceStandaloneC(v string) string {
	// PEP 440 accepts "1.0c1" as an alias for "1.0rc1".
	re := regexp.MustCompile(`([0-9])c([0-9])`)
	return re.ReplaceAllString(v, `${1}rc${2}`)
}

// String returns a stable evidence representation: ecosystem:registry/canonical@version.
func (i Identity) String() string {
	s := i.Ecosystem + ":" + i.RegistryID + "/" + i.CanonicalName
	if i.ExactVersion != "" {
		s += "@" + i.ExactVersion
	} else if i.RequestedConstraint != "" {
		s += "@" + i.RequestedConstraint
	}
	return s
}

// RegistryBound reports whether the identity points at an approved registry with a
// canonical name and an exact version.
func (i Identity) RegistryBound() bool {
	return i.SourceKind == SourceRegistry && i.RegistryID != "" && i.RegistryURL != "" &&
		i.CanonicalName != "" && i.ConstraintKind == ConstraintExact && i.ExactVersion != ""
}

// PURL returns the package URL for the identity when it is registry-bound.
func (i Identity) PURL() string {
	if i.CanonicalName == "" || i.ExactVersion == "" {
		return ""
	}
	switch i.Ecosystem {
	case EcosystemPyPI:
		return "pkg:pypi/" + i.CanonicalName + "@" + i.ExactVersion
	case EcosystemNPM:
		name := strings.ReplaceAll(i.CanonicalName, "@", "%40")
		return "pkg:npm/" + name + "@" + i.ExactVersion
	default:
		return ""
	}
}

func sanitizeLocalReference(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\\' || r == ' ' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > 120 {
		out = out[:120]
	}
	if out == "" {
		return "unnamed"
	}
	return out
}
