// Package installplan implements immutable, digest-bound installation plans.
//
// A plan is not an authorization token by itself. It records exactly what was
// verified, under which policy, for which operation, and until when. Any mutation
// invalidates the plan digest; an expired, incomplete or policy-incompatible plan
// must not authorize a mediated installation.
package installplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/artifact"
	"github.com/kernveil/kernveil/internal/config"
	"github.com/kernveil/kernveil/internal/depgraph"
	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/pkgid"
)

// SchemaVersion is the plan schema written by this build.
const SchemaVersion = 1

// Supported installer operations.
const (
	OperationNPMCI            = "npm_ci_lockfile"
	OperationPipInstallHashes = "pip_install_hashes"
)

// InputDigest returns the SHA-256 hex digest used to bind installer input bytes.
func InputDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Plan verification states.
const (
	VerificationVerified    = "VERIFIED"
	VerificationUnverified  = "UNVERIFIED"
	VerificationUnsupported = "UNSUPPORTED"
)

var (
	ErrPlanModified       = errors.New("installation plan digest does not match its contents")
	ErrPlanExpired        = errors.New("installation plan has expired")
	ErrPlanIncomplete     = errors.New("installation plan is incomplete")
	ErrPlanPolicyMismatch = errors.New("installation plan was produced under a different policy")
	ErrPlanSchema         = errors.New("unsupported installation plan schema")
	ErrPlanOperation      = errors.New("unsupported installation operation")
)

// ArtifactRecord is one exact artifact bound into the plan.
type ArtifactRecord struct {
	Ecosystem      string            `json:"ecosystem"`
	Name           string            `json:"name"`
	Version        string            `json:"version"`
	Filename       string            `json:"filename"`
	Kind           string            `json:"kind,omitempty"`
	URL            string            `json:"url,omitempty"`
	Digests        []artifact.Digest `json:"digests"`
	Size           int64             `json:"size,omitempty"`
	VerifiedDigest string            `json:"verified_digest,omitempty"`
	Status         string            `json:"status"`
	RequiresPython string            `json:"requires_python,omitempty"`
	Yanked         bool              `json:"yanked,omitempty"`
}

// Verification summarizes what was actually established before planning.
type Verification struct {
	MetadataVerified       bool   `json:"metadata_verified"`
	ArtifactDigestVerified bool   `json:"artifact_digest_verified"`
	ClosureEstablished     bool   `json:"closure_established"`
	PinnedSetComplete      bool   `json:"pinned_set_complete"`
	ProvenanceStatus       string `json:"provenance_status"`
	VulnerabilityStatus    string `json:"vulnerability_status"`
	MetadataFetchedAtUTC   string `json:"metadata_fetched_at_utc,omitempty"`
}

// Plan is the immutable authorization-bearing record.
type Plan struct {
	SchemaVersion int    `json:"schema_version"`
	PlanID        string `json:"plan_id"`
	CreatedAtUTC  string `json:"created_at_utc"`
	ExpiresAtUTC  string `json:"expires_at_utc"`
	Ecosystem     string `json:"ecosystem"`
	Environment   string `json:"environment"`
	Operation     string `json:"operation"`
	TargetDir     string `json:"target_dir"`
	// InstallInput is the lockfile/requirements path relative to TargetDir.
	InstallInput string `json:"install_input"`
	// InstallInputDigest binds the exact bytes the installer may consume, preventing
	// substitution between planning and dispatch.
	InstallInputDigest string           `json:"install_input_digest"`
	RootIdentity       pkgid.Identity   `json:"root_identity"`
	Graph              depgraph.Graph   `json:"dependency_graph"`
	Artifacts          []ArtifactRecord `json:"artifacts"`
	PolicyVersion      string           `json:"policy_version"`
	PolicyDigest       string           `json:"policy_digest"`
	Verification       Verification     `json:"verification"`
	// Restrictions are the enforced installer restrictions recorded for evidence.
	Restrictions []string `json:"restrictions"`
	PlanDigest   string   `json:"plan_digest"`
}

// New validates inputs, derives the deterministic digest and plan ID.
func New(p Plan, now time.Time) (Plan, error) {
	if p.SchemaVersion == 0 {
		p.SchemaVersion = SchemaVersion
	}
	if p.SchemaVersion != SchemaVersion {
		return Plan{}, fmt.Errorf("%w: %d", ErrPlanSchema, p.SchemaVersion)
	}
	if p.CreatedAtUTC == "" {
		p.CreatedAtUTC = now.UTC().Format(time.RFC3339Nano)
	}
	if p.ExpiresAtUTC == "" {
		p.ExpiresAtUTC = now.UTC().Add(15 * time.Minute).Format(time.RFC3339Nano)
	}
	if p.Environment == "" {
		p.Environment = "local"
	}
	p.PlanID = ""
	p.PlanDigest = ""
	if err := p.validateStructure(); err != nil {
		return Plan{}, err
	}
	if err := p.validateLifetime(); err != nil {
		return Plan{}, err
	}
	sort.Slice(p.Artifacts, func(i, j int) bool {
		if p.Artifacts[i].Name != p.Artifacts[j].Name {
			return p.Artifacts[i].Name < p.Artifacts[j].Name
		}
		return p.Artifacts[i].Filename < p.Artifacts[j].Filename
	})
	digest, err := computeDigest(p)
	if err != nil {
		return Plan{}, err
	}
	p.PlanDigest = digest
	p.PlanID = "kvp-" + digest[:32]
	return p, nil
}

func (p Plan) validateStructure() error {
	if p.Ecosystem != pkgid.EcosystemPyPI && p.Ecosystem != pkgid.EcosystemNPM {
		return fmt.Errorf("%w: ecosystem %q", ErrPlanIncomplete, p.Ecosystem)
	}
	switch p.Operation {
	case OperationNPMCI:
		if p.Ecosystem != pkgid.EcosystemNPM {
			return fmt.Errorf("%w: operation %s requires npm", ErrPlanOperation, p.Operation)
		}
	case OperationPipInstallHashes:
		if p.Ecosystem != pkgid.EcosystemPyPI {
			return fmt.Errorf("%w: operation %s requires pypi", ErrPlanOperation, p.Operation)
		}
	default:
		return fmt.Errorf("%w: %q", ErrPlanOperation, p.Operation)
	}
	if strings.TrimSpace(p.TargetDir) == "" || !filepath.IsAbs(p.TargetDir) {
		return fmt.Errorf("%w: target_dir must be an absolute path", ErrPlanIncomplete)
	}
	if strings.TrimSpace(p.InstallInput) == "" || filepath.IsAbs(p.InstallInput) ||
		strings.HasPrefix(p.InstallInput, "/") || strings.HasPrefix(p.InstallInput, "\\") ||
		filepath.VolumeName(p.InstallInput) != "" || strings.Contains(p.InstallInput, "..") {
		return fmt.Errorf("%w: install_input must be a relative path inside target_dir", ErrPlanIncomplete)
	}
	if len(p.InstallInputDigest) != 64 {
		return fmt.Errorf("%w: install_input_digest must be a SHA-256 hex digest", ErrPlanIncomplete)
	}
	if p.RootIdentity.CanonicalName == "" || p.RootIdentity.ExactVersion == "" {
		return fmt.Errorf("%w: root identity must be an exact package identity", ErrPlanIncomplete)
	}
	if p.PolicyVersion == "" || len(p.PolicyDigest) != 64 {
		return fmt.Errorf("%w: policy version and digest are required", ErrPlanIncomplete)
	}
	if len(p.Graph.Nodes) == 0 {
		return fmt.Errorf("%w: dependency graph has no nodes", ErrPlanIncomplete)
	}
	if len(p.Artifacts) == 0 {
		return fmt.Errorf("%w: no artifacts are bound", ErrPlanIncomplete)
	}
	if p.Graph.Ecosystem != p.Ecosystem {
		return fmt.Errorf("%w: graph ecosystem %q != plan ecosystem %q", ErrPlanIncomplete, p.Graph.Ecosystem, p.Ecosystem)
	}
	seen := make(map[string]struct{}, len(p.Artifacts))
	for _, a := range p.Artifacts {
		if a.Name == "" || a.Version == "" {
			return fmt.Errorf("%w: artifact identity is incomplete", ErrPlanIncomplete)
		}
		if a.Ecosystem == pkgid.EcosystemNPM && a.Filename == "" {
			return fmt.Errorf("%w: npm artifact %s@%s requires a filename", ErrPlanIncomplete, a.Name, a.Version)
		}
		key := a.Ecosystem + "/" + a.Name + "@" + a.Version + "/" + a.Filename
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: duplicate artifact %s", ErrPlanIncomplete, key)
		}
		seen[key] = struct{}{}
		if len(a.Digests) == 0 {
			return fmt.Errorf("%w: artifact %s has no digest", ErrPlanIncomplete, key)
		}
		switch a.Status {
		case VerificationVerified, VerificationUnverified, VerificationUnsupported:
		default:
			return fmt.Errorf("%w: artifact %s has invalid status %q", ErrPlanIncomplete, key, a.Status)
		}
		if a.Status == VerificationVerified {
			matched := false
			for _, d := range a.Digests {
				if d.String() == a.VerifiedDigest {
					matched = true
				}
			}
			if !matched {
				return fmt.Errorf("%w: verified artifact %s digest is not among its declared digests", ErrPlanIncomplete, key)
			}
		}
	}
	return nil
}

type digestPayload struct {
	SchemaVersion      int              `json:"schema_version"`
	CreatedAtUTC       string           `json:"created_at_utc"`
	ExpiresAtUTC       string           `json:"expires_at_utc"`
	Ecosystem          string           `json:"ecosystem"`
	Environment        string           `json:"environment"`
	Operation          string           `json:"operation"`
	TargetDir          string           `json:"target_dir"`
	InstallInput       string           `json:"install_input"`
	InstallInputDigest string           `json:"install_input_digest"`
	RootIdentity       pkgid.Identity   `json:"root_identity"`
	GraphDigest        string           `json:"graph_digest"`
	Artifacts          []ArtifactRecord `json:"artifacts"`
	PolicyVersion      string           `json:"policy_version"`
	PolicyDigest       string           `json:"policy_digest"`
	Verification       Verification     `json:"verification"`
	Restrictions       []string         `json:"restrictions"`
}

func computeDigest(p Plan) (string, error) {
	graphDigest, err := p.Graph.Digest()
	if err != nil {
		return "", err
	}
	payload := digestPayload{
		SchemaVersion:      p.SchemaVersion,
		CreatedAtUTC:       p.CreatedAtUTC,
		ExpiresAtUTC:       p.ExpiresAtUTC,
		Ecosystem:          p.Ecosystem,
		Environment:        p.Environment,
		Operation:          p.Operation,
		TargetDir:          p.TargetDir,
		InstallInput:       p.InstallInput,
		InstallInputDigest: p.InstallInputDigest,
		RootIdentity:       p.RootIdentity,
		GraphDigest:        graphDigest,
		Artifacts:          p.Artifacts,
		PolicyVersion:      p.PolicyVersion,
		PolicyDigest:       p.PolicyDigest,
		Verification:       p.Verification,
		Restrictions:       p.Restrictions,
	}
	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyIntegrity checks schema, structure, digest and plan-ID binding without
// evaluating expiration. It is suitable for evidence export of an older plan.
func (p Plan) VerifyIntegrity() error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: %d", ErrPlanSchema, p.SchemaVersion)
	}
	if err := p.validateStructure(); err != nil {
		return err
	}
	digest, err := computeDigest(p)
	if err != nil {
		return err
	}
	if digest != p.PlanDigest {
		return ErrPlanModified
	}
	if p.PlanID != "kvp-"+digest[:32] {
		return ErrPlanModified
	}
	return nil
}

// Validate checks plan integrity, expiration and policy binding. It performs no
// registry or filesystem access beyond the plan itself.
func (p Plan) Validate(now time.Time, policyDigest string) error {
	if err := p.VerifyIntegrity(); err != nil {
		return err
	}
	if err := p.validateLifetime(); err != nil {
		return err
	}
	expires, _ := time.Parse(time.RFC3339Nano, p.ExpiresAtUTC)
	if !now.UTC().Before(expires) {
		return ErrPlanExpired
	}
	if policyDigest != "" && policyDigest != p.PolicyDigest {
		return ErrPlanPolicyMismatch
	}
	return nil
}

func (p Plan) validateLifetime() error {
	expires, err := time.Parse(time.RFC3339Nano, p.ExpiresAtUTC)
	if err != nil {
		return fmt.Errorf("%w: invalid expiry", ErrPlanIncomplete)
	}
	created, err := time.Parse(time.RFC3339Nano, p.CreatedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: invalid creation time", ErrPlanIncomplete)
	}
	if !expires.After(created) {
		return fmt.Errorf("%w: expiry is not after creation", ErrPlanIncomplete)
	}
	if expires.Sub(created) > 24*time.Hour {
		return fmt.Errorf("%w: plan lifetime exceeds 24 hours", ErrPlanIncomplete)
	}
	return nil
}

// ValidateStrict additionally requires artifact digest verification and either an
// established closure or a complete pinned set.
func (p Plan) ValidateStrict(now time.Time, policyDigest string) error {
	if err := p.Validate(now, policyDigest); err != nil {
		return err
	}
	if !p.Verification.ArtifactDigestVerified {
		return fmt.Errorf("%w: artifact digests were not verified", ErrPlanIncomplete)
	}
	if !p.Verification.ClosureEstablished && !p.Verification.PinnedSetComplete {
		return fmt.Errorf("%w: neither a dependency closure nor a complete pinned set is established", ErrPlanIncomplete)
	}
	for _, a := range p.Artifacts {
		if a.Status != VerificationVerified {
			return fmt.Errorf("%w: artifact %s/%s@%s is %s", ErrPlanIncomplete, a.Ecosystem, a.Name, a.Version, a.Status)
		}
	}
	return nil
}

// Marshal returns indented JSON with a trailing newline.
func (p Plan) Marshal() ([]byte, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteFile persists the plan atomically with owner-only permissions.
func WriteFile(path string, p Plan) error {
	data, err := p.Marshal()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create plan directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".plan-*")
	if err != nil {
		return fmt.Errorf("create temp plan: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write plan: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync plan: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close plan: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("set plan permissions: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish plan: %w", err)
	}
	return nil
}

// LoadFile strictly decodes a plan and rejects duplicate keys and unknown members.
func LoadFile(path string) (Plan, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Plan{}, fmt.Errorf("stat plan: %w", err)
	}
	if info.IsDir() {
		return Plan{}, errors.New("plan path is a directory")
	}
	if info.Size() > 8<<20 {
		return Plan{}, errors.New("plan exceeds 8 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Plan{}, fmt.Errorf("read plan: %w", err)
	}
	return Decode(data)
}

// Decode strictly decodes a bounded plan document. It is pure so decoding can be
// fuzzed without filesystem cost.
func Decode(data []byte) (Plan, error) {
	if len(data) == 0 {
		return Plan{}, errors.New("empty plan document")
	}
	if len(data) > 8<<20 {
		return Plan{}, errors.New("plan exceeds 8 MiB")
	}
	if err := config.ValidateJSONStrict(data, 64); err != nil {
		return Plan{}, fmt.Errorf("strict plan validation failed: %w", err)
	}
	var p Plan
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Plan{}, fmt.Errorf("decode plan: %w", err)
	}
	return p, nil
}

// Expiry returns the parsed expiry time.
func (p Plan) Expiry() (time.Time, error) {
	return time.Parse(time.RFC3339Nano, p.ExpiresAtUTC)
}
