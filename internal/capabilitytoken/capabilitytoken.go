// Package capabilitytoken implements KERNVEIL's versioned, domain-separated,
// Ed25519ctx-signed capability authorization tokens and canonical action digests.
//
// Security note: Capability tokens issued by this package are signed, narrowly
// scoped bearer credentials (not cryptographic proof-of-possession tokens).
// Possession by an unauthorized process inside the same trust domain enables
// replay until expiration, single-use consumption, or revocation. Untrusted tokens
// cannot introduce their own verification keys; all verification resolves keys
// strictly by (issuer, key_id) in a trusted local keyring.Store.
package capabilitytoken

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/kernveil/kernveil/internal/identity"
	"github.com/kernveil/kernveil/internal/keyring"
)

const (
	SchemaVersion      = 1
	ActionSchemaVer    = 1
	MaxTokenBytes      = 64 * 1024
	MaxCapabilityTTL   = 24 * time.Hour
	MaxBoundedUses     = 100
	UsageSingleUse     = "SINGLE_USE"
	UsageBounded       = "BOUNDED_USES"
	BearerModelLabel   = "SIGNED_BEARER_CREDENTIAL_NOT_POP"
	ActionDigestPrefix = "kernveil-action-v1\x00"
	ContextPrefix      = "kernveil-cap-v1:"

	DomainMCP           = identity.DomainMCP
	DomainInstaller     = identity.DomainInstaller
	DomainConfinedExec  = identity.DomainConfinedExec
	DomainAdminApproval = identity.DomainAdminApproval
	DomainRecovery      = identity.DomainRecovery
)

var (
	ErrTokenMalformed   = errors.New("capability: malformed or invalid token")
	ErrUnsupportedVer   = errors.New("capability: unsupported schema version")
	ErrDomainMismatch   = errors.New("capability: authorization domain mismatch")
	ErrScopeMismatch    = errors.New("capability: scope or resource binding mismatch")
	ErrActionMismatch   = errors.New("capability: canonical action digest mismatch")
	ErrPolicyMismatch   = errors.New("capability: policy digest mismatch")
	ErrSessionMismatch  = errors.New("capability: session id mismatch")
	ErrAudienceMismatch = errors.New("capability: audience mismatch")
	ErrTokenExpired     = errors.New("capability: token is expired")
	ErrTokenNotYetValid = errors.New("capability: token is not yet valid (nbf)")
	ErrSignatureInvalid = errors.New("capability: invalid Ed25519ctx signature")
)

// ActionSpec defines the supervisor-computed canonical action bound to a grant.
type ActionSpec struct {
	Domain string `json:"domain"`

	SessionID    string `json:"session_id"`
	PolicyDigest string `json:"policy_digest"`
	ActionSalt   string `json:"action_salt,omitempty"`

	// MCP domain fields:
	ServerID          string         `json:"server_id,omitempty"`
	ToolName          string         `json:"tool_name,omitempty"`
	ToolFingerprint   string         `json:"tool_fingerprint,omitempty"`
	CatalogGeneration uint64         `json:"catalog_generation,omitempty"`
	Args              map[string]any `json:"args,omitempty"`

	// Installer domain fields:
	Ecosystem            string            `json:"ecosystem,omitempty"`
	PlanID               string            `json:"plan_id,omitempty"`
	PlanDigest           string            `json:"plan_digest,omitempty"`
	InputDigest          string            `json:"input_digest,omitempty"`
	ArtifactDigests      map[string]string `json:"artifact_digests,omitempty"`
	TargetDir            string            `json:"target_dir,omitempty"`
	SandboxProfileDigest string            `json:"sandbox_profile_digest,omitempty"`

	// Confined execution domain fields:
	Executable string   `json:"executable,omitempty"`
	ExecArgs   []string `json:"exec_args,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
	Env        []string `json:"env,omitempty"`

	// Administrative approval domain fields:
	ApprovalID         string `json:"approval_id,omitempty"`
	TargetActionDigest string `json:"target_action_digest,omitempty"`

	// Filesystem recovery domain fields (Mission 05):
	RecoveryPlanID          string `json:"recovery_plan_id,omitempty"`
	RecoveryPlanDigest      string `json:"recovery_plan_digest,omitempty"`
	TargetRoot              string `json:"target_root,omitempty"`
	SnapshotID              string `json:"snapshot_id,omitempty"`
	ExpectedPostStateDigest string `json:"expected_post_state_digest,omitempty"`
}

// ValidDomain reports whether domain is one of the isolated authorization domains.
func ValidDomain(domain string) bool {
	switch domain {
	case DomainMCP, DomainInstaller, DomainConfinedExec, DomainAdminApproval, DomainRecovery:
		return true
	default:
		return false
	}
}

// NewActionSalt returns an unpredictable 128-bit salt protecting low-entropy args in digests.
func NewActionSalt() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NewCapabilityID generates a unique capability identifier ("kvc-...").
func NewCapabilityID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "kvc-" + hex.EncodeToString(b[:]), nil
}

// ComputeArgumentsDigest computes a deterministic salted SHA-256 over canonical JSON arguments.
func ComputeArgumentsDigest(args map[string]any, salt string) (string, error) {
	if args == nil {
		args = map[string]any{}
	}
	canon, err := identity.MarshalCanonical(args)
	if err != nil {
		return "", fmt.Errorf("canonicalize args: %w", err)
	}
	h := sha256.New()
	h.Write([]byte("kernveil-args-v1\x00"))
	h.Write([]byte(salt))
	h.Write([]byte{0})
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RejectDuplicateJSONKeys parses raw JSON bytes and fails if any object contains duplicate keys.
func RejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkJSONValueUniqueKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func checkJSONValueUniqueKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValueUniqueKeys(dec); err != nil {
				return err
			}
		}
		if endTok, endErr := dec.Token(); endErr != nil || endTok != json.Delim('}') {
			return errors.New("unclosed JSON object")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValueUniqueKeys(dec); err != nil {
				return err
			}
		}
		if endTok, endErr := dec.Token(); endErr != nil || endTok != json.Delim(']') {
			return errors.New("unclosed JSON array")
		}
	}
	return nil
}

// ComputeActionDigest computes the domain-separated canonical action digest inside the trusted boundary.
func ComputeActionDigest(spec ActionSpec) (string, error) {
	if !ValidDomain(spec.Domain) {
		return "", fmt.Errorf("%w: invalid domain %q", ErrDomainMismatch, spec.Domain)
	}
	if strings.TrimSpace(spec.SessionID) == "" || strings.TrimSpace(spec.PolicyDigest) == "" {
		return "", fmt.Errorf("%w: session_id and policy_digest are required", ErrTokenMalformed)
	}

	payload := map[string]any{
		"schema_version": ActionSchemaVer,
		"domain":         spec.Domain,
		"session_id":     spec.SessionID,
		"policy_digest":  spec.PolicyDigest,
		"action_salt":    spec.ActionSalt,
	}

	switch spec.Domain {
	case DomainMCP:
		if strings.TrimSpace(spec.ServerID) == "" || strings.TrimSpace(spec.ToolName) == "" {
			return "", fmt.Errorf("%w: server_id and tool_name required for mcp_tool_call", ErrTokenMalformed)
		}
		argsDig, err := ComputeArgumentsDigest(spec.Args, spec.ActionSalt)
		if err != nil {
			return "", err
		}
		payload["server_id"] = spec.ServerID
		payload["tool_name"] = spec.ToolName
		payload["tool_fingerprint"] = spec.ToolFingerprint
		payload["catalog_generation"] = spec.CatalogGeneration
		payload["arguments_digest"] = argsDig

	case DomainInstaller:
		if strings.TrimSpace(spec.Ecosystem) == "" || strings.TrimSpace(spec.PlanID) == "" || strings.TrimSpace(spec.PlanDigest) == "" {
			return "", fmt.Errorf("%w: ecosystem, plan_id, and plan_digest required for installer_apply", ErrTokenMalformed)
		}
		artifactsDig, err := canonicalArtifactsDigest(spec.ArtifactDigests)
		if err != nil {
			return "", err
		}
		payload["ecosystem"] = spec.Ecosystem
		payload["plan_id"] = spec.PlanID
		payload["plan_digest"] = spec.PlanDigest
		payload["input_digest"] = spec.InputDigest
		payload["artifacts_digest"] = artifactsDig
		payload["target_dir"] = spec.TargetDir
		payload["sandbox_profile_digest"] = spec.SandboxProfileDigest

	case DomainConfinedExec:
		if strings.TrimSpace(spec.Executable) == "" || strings.TrimSpace(spec.SandboxProfileDigest) == "" {
			return "", fmt.Errorf("%w: executable and sandbox_profile_digest required for confined_exec", ErrTokenMalformed)
		}
		execArgs := spec.ExecArgs
		if execArgs == nil {
			execArgs = []string{}
		}
		envList := append([]string(nil), spec.Env...)
		sort.Strings(envList)
		envCanon, err := identity.MarshalCanonical(envList)
		if err != nil {
			return "", err
		}
		envSum := sha256.Sum256(envCanon)
		payload["executable"] = spec.Executable
		payload["exec_args"] = execArgs
		payload["working_dir"] = spec.WorkingDir
		payload["env_digest"] = hex.EncodeToString(envSum[:])
		payload["sandbox_profile_digest"] = spec.SandboxProfileDigest

	case DomainAdminApproval:
		if strings.TrimSpace(spec.ApprovalID) == "" || strings.TrimSpace(spec.TargetActionDigest) == "" {
			return "", fmt.Errorf("%w: approval_id and target_action_digest required for admin_approval", ErrTokenMalformed)
		}
		payload["approval_id"] = spec.ApprovalID
		payload["target_action_digest"] = spec.TargetActionDigest

	case DomainRecovery:
		if strings.TrimSpace(spec.RecoveryPlanID) == "" || strings.TrimSpace(spec.RecoveryPlanDigest) == "" ||
			strings.TrimSpace(spec.TargetRoot) == "" || strings.TrimSpace(spec.SnapshotID) == "" {
			return "", fmt.Errorf("%w: recovery_plan_id, recovery_plan_digest, target_root, and snapshot_id required for filesystem_recovery", ErrTokenMalformed)
		}
		payload["recovery_plan_id"] = spec.RecoveryPlanID
		payload["recovery_plan_digest"] = spec.RecoveryPlanDigest
		payload["target_root"] = spec.TargetRoot
		payload["snapshot_id"] = spec.SnapshotID
		payload["expected_post_state_digest"] = spec.ExpectedPostStateDigest
	}

	canon, err := identity.MarshalCanonical(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(ActionDigestPrefix))
	h.Write([]byte(spec.Domain))
	h.Write([]byte{0})
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func canonicalArtifactsDigest(m map[string]string) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	canon, err := identity.MarshalCanonical(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Token is a versioned, domain-separated, Ed25519ctx-signed scoped authorization grant.
type Token struct {
	SchemaVersion        int    `json:"schema_version"`
	CapabilityID         string `json:"capability_id"`
	Algorithm            string `json:"algorithm"`
	Context              string `json:"context"`
	Issuer               string `json:"issuer"`
	KeyID                string `json:"key_id"`
	Subject              string `json:"subject"`
	Audience             string `json:"audience"`
	SessionID            string `json:"session_id"`
	Domain               string `json:"domain"`
	ResourceIdentity     string `json:"resource_identity,omitempty"`
	ServerID             string `json:"server_id,omitempty"`
	ToolName             string `json:"tool_name,omitempty"`
	ToolFingerprint      string `json:"tool_fingerprint,omitempty"`
	PlanDigest           string `json:"plan_digest,omitempty"`
	SandboxProfileDigest string `json:"sandbox_profile_digest,omitempty"`
	PolicyDigest         string `json:"policy_digest"`
	ActionDigest         string `json:"action_digest"`
	ActionSalt           string `json:"action_salt,omitempty"`
	IssuedAtUTC          string `json:"issued_at_utc"`
	NotBeforeUTC         string `json:"not_before_utc"`
	ExpiresAtUTC         string `json:"expires_at_utc"`
	UsageRestriction     string `json:"usage_restriction"`
	MaxUses              int    `json:"max_uses"`
	BearerModel          string `json:"bearer_model"`
	SignatureB64         string `json:"signature_b64"`
}

// IssueRequest parameterizes signing a narrowly scoped capability token.
type IssueRequest struct {
	Issuer               string
	KeyID                string
	Subject              string
	Audience             string
	SessionID            string
	Domain               string
	ResourceIdentity     string
	ServerID             string
	ToolName             string
	ToolFingerprint      string
	PlanDigest           string
	SandboxProfileDigest string
	PolicyDigest         string
	Action               ActionSpec
	NotBeforeOffset      time.Duration
	TTL                  time.Duration
	MaxUses              int
}

func canonicalTokenPayload(t Token) ([]byte, error) {
	m := map[string]any{
		"schema_version":         t.SchemaVersion,
		"capability_id":          t.CapabilityID,
		"algorithm":              t.Algorithm,
		"context":                t.Context,
		"issuer":                 t.Issuer,
		"key_id":                 t.KeyID,
		"subject":                t.Subject,
		"audience":               t.Audience,
		"session_id":             t.SessionID,
		"domain":                 t.Domain,
		"resource_identity":      t.ResourceIdentity,
		"server_id":              t.ServerID,
		"tool_name":              t.ToolName,
		"tool_fingerprint":       t.ToolFingerprint,
		"plan_digest":            t.PlanDigest,
		"sandbox_profile_digest": t.SandboxProfileDigest,
		"policy_digest":          t.PolicyDigest,
		"action_digest":          t.ActionDigest,
		"action_salt":            t.ActionSalt,
		"issued_at_utc":          t.IssuedAtUTC,
		"not_before_utc":         t.NotBeforeUTC,
		"expires_at_utc":         t.ExpiresAtUTC,
		"usage_restriction":      t.UsageRestriction,
		"max_uses":               t.MaxUses,
		"bearer_model":           t.BearerModel,
	}
	return identity.MarshalCanonical(m)
}

// Issue validates scope invariants, computes the canonical action digest inside
// the supervisor boundary, and signs the token using Ed25519ctx.
func Issue(kr *keyring.Store, req IssueRequest, now time.Time) (Token, error) {
	return issueSigned(kr, req, "", now)
}

// IssueWithDigest signs a narrowly scoped capability token using a caller-verified
// precomputed SHA-256 ActionDigest (e.g. from a persisted, arg-redacted approval request).
func IssueWithDigest(kr *keyring.Store, req IssueRequest, precomputedActionDigest string, now time.Time) (Token, error) {
	d := strings.ToLower(strings.TrimSpace(precomputedActionDigest))
	if !isHexSHA256(d) {
		return Token{}, fmt.Errorf("%w: precomputed action digest must be 64 hex chars", ErrTokenMalformed)
	}
	return issueSigned(kr, req, d, now)
}

func issueSigned(kr *keyring.Store, req IssueRequest, precomputedActionDigest string, now time.Time) (Token, error) {
	if kr == nil {
		return Token{}, errors.New("capability: keyring store is required to issue tokens")
	}
	if !ValidDomain(req.Domain) {
		return Token{}, fmt.Errorf("%w: %q", ErrDomainMismatch, req.Domain)
	}
	if strings.TrimSpace(req.Issuer) == "" || strings.TrimSpace(req.Subject) == "" || strings.TrimSpace(req.Audience) == "" {
		return Token{}, fmt.Errorf("%w: issuer, subject, and audience are required", ErrTokenMalformed)
	}
	if strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.PolicyDigest) == "" {
		return Token{}, fmt.Errorf("%w: session_id and policy_digest are required", ErrTokenMalformed)
	}
	if req.TTL <= 0 || req.TTL > MaxCapabilityTTL {
		return Token{}, fmt.Errorf("%w: TTL %s out of range (0, %s]", ErrTokenMalformed, req.TTL, MaxCapabilityTTL)
	}
	maxUses := req.MaxUses
	if maxUses <= 0 {
		maxUses = 1
	}
	if maxUses > MaxBoundedUses {
		return Token{}, fmt.Errorf("%w: max_uses %d exceeds limit %d", ErrTokenMalformed, maxUses, MaxBoundedUses)
	}
	restriction := UsageSingleUse
	if maxUses > 1 {
		restriction = UsageBounded
	}

	req.Action.Domain = req.Domain
	req.Action.SessionID = req.SessionID
	req.Action.PolicyDigest = req.PolicyDigest
	if req.Action.ActionSalt == "" && req.Domain == DomainMCP {
		salt, err := NewActionSalt()
		if err != nil {
			return Token{}, err
		}
		req.Action.ActionSalt = salt
	}
	actionDigest := precomputedActionDigest
	if actionDigest == "" {
		var err error
		actionDigest, err = ComputeActionDigest(req.Action)
		if err != nil {
			return Token{}, err
		}
	}
	capID, err := NewCapabilityID()
	if err != nil {
		return Token{}, err
	}
	// Resolve signing key metadata first so KeyID is committed inside signed payload.
	var keyRec keyring.PublicKeyRecord
	if req.KeyID != "" {
		k, err := kr.InspectKey(req.KeyID)
		if err != nil {
			return Token{}, err
		}
		keyRec = k
	} else {
		k, err := kr.ActiveKeyForIssuer(req.Issuer)
		if err != nil {
			return Token{}, err
		}
		keyRec = k
	}

	nowUTC := now.UTC()
	nbf := nowUTC.Add(req.NotBeforeOffset)
	exp := nowUTC.Add(req.TTL)
	if nbf.After(exp) {
		return Token{}, fmt.Errorf("%w: not_before cannot follow expires_at", ErrTokenMalformed)
	}

	tok := Token{
		SchemaVersion:        SchemaVersion,
		CapabilityID:         capID,
		Algorithm:            keyring.AlgorithmEd25519,
		Context:              ContextPrefix + req.Domain,
		Issuer:               req.Issuer,
		KeyID:                keyRec.KeyID,
		Subject:              req.Subject,
		Audience:             req.Audience,
		SessionID:            req.SessionID,
		Domain:               req.Domain,
		ResourceIdentity:     req.ResourceIdentity,
		ServerID:             firstNonEmpty(req.ServerID, req.Action.ServerID),
		ToolName:             firstNonEmpty(req.ToolName, req.Action.ToolName),
		ToolFingerprint:      firstNonEmpty(req.ToolFingerprint, req.Action.ToolFingerprint),
		PlanDigest:           firstNonEmpty(req.PlanDigest, req.Action.PlanDigest),
		SandboxProfileDigest: firstNonEmpty(req.SandboxProfileDigest, req.Action.SandboxProfileDigest),
		PolicyDigest:         req.PolicyDigest,
		ActionDigest:         actionDigest,
		ActionSalt:           req.Action.ActionSalt,
		IssuedAtUTC:          nowUTC.Format(time.RFC3339Nano),
		NotBeforeUTC:         nbf.Format(time.RFC3339Nano),
		ExpiresAtUTC:         exp.Format(time.RFC3339Nano),
		UsageRestriction:     restriction,
		MaxUses:              maxUses,
		BearerModel:          BearerModelLabel,
	}
	canon, err := canonicalTokenPayload(tok)
	if err != nil {
		return Token{}, err
	}
	sig, _, err := kr.Sign(req.Issuer, keyRec.KeyID, tok.Context, canon)
	if err != nil {
		return Token{}, err
	}
	tok.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	return tok, nil
}

// DecodeToken strictly validates and decodes a serialized capability token.
func DecodeToken(raw []byte) (Token, error) {
	if len(raw) == 0 || len(raw) > MaxTokenBytes {
		return Token{}, fmt.Errorf("%w: payload size %d out of bounds", ErrTokenMalformed, len(raw))
	}
	if err := RejectDuplicateJSONKeys(raw); err != nil {
		return Token{}, fmt.Errorf("%w: %v", ErrTokenMalformed, err)
	}
	var tok Token
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tok); err != nil {
		return Token{}, fmt.Errorf("%w: %v", ErrTokenMalformed, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Token{}, fmt.Errorf("%w: trailing tokens", ErrTokenMalformed)
	}
	if err := ValidateTokenStructure(tok); err != nil {
		return Token{}, err
	}
	return tok, nil
}

// ValidateTokenStructure enforces schema version, algorithm, context, capability ID,
// bounded lifetime, usage limits, and required scope invariants without trusting keys inside the token.
func ValidateTokenStructure(tok Token) error {
	if tok.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: %d", ErrUnsupportedVer, tok.SchemaVersion)
	}
	if tok.Algorithm != keyring.AlgorithmEd25519 {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrTokenMalformed, tok.Algorithm)
	}
	if !ValidDomain(tok.Domain) {
		return fmt.Errorf("%w: unknown domain %q", ErrDomainMismatch, tok.Domain)
	}
	if tok.Context != ContextPrefix+tok.Domain {
		return fmt.Errorf("%w: context %q does not match domain %q", ErrDomainMismatch, tok.Context, tok.Domain)
	}
	if !strings.HasPrefix(tok.CapabilityID, "kvc-") || len(tok.CapabilityID) < 12 || len(tok.CapabilityID) > 64 {
		return fmt.Errorf("%w: invalid capability_id %q", ErrTokenMalformed, tok.CapabilityID)
	}
	if strings.TrimSpace(tok.Issuer) == "" || strings.TrimSpace(tok.KeyID) == "" ||
		strings.TrimSpace(tok.Subject) == "" || strings.TrimSpace(tok.Audience) == "" ||
		strings.TrimSpace(tok.SessionID) == "" || strings.TrimSpace(tok.PolicyDigest) == "" ||
		strings.TrimSpace(tok.ActionDigest) == "" || strings.TrimSpace(tok.SignatureB64) == "" {
		return fmt.Errorf("%w: missing required fields", ErrTokenMalformed)
	}
	if tok.MaxUses < 1 || tok.MaxUses > MaxBoundedUses {
		return fmt.Errorf("%w: invalid max_uses %d", ErrTokenMalformed, tok.MaxUses)
	}
	if tok.UsageRestriction == UsageSingleUse && tok.MaxUses != 1 {
		return fmt.Errorf("%w: SINGLE_USE requires max_uses == 1", ErrTokenMalformed)
	}
	if tok.UsageRestriction != UsageSingleUse && tok.UsageRestriction != UsageBounded {
		return fmt.Errorf("%w: invalid usage_restriction %q", ErrTokenMalformed, tok.UsageRestriction)
	}

	iat, err := time.Parse(time.RFC3339Nano, tok.IssuedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: invalid issued_at_utc", ErrTokenMalformed)
	}
	nbf, err := time.Parse(time.RFC3339Nano, tok.NotBeforeUTC)
	if err != nil {
		return fmt.Errorf("%w: invalid not_before_utc", ErrTokenMalformed)
	}
	exp, err := time.Parse(time.RFC3339Nano, tok.ExpiresAtUTC)
	if err != nil {
		return fmt.Errorf("%w: invalid expires_at_utc", ErrTokenMalformed)
	}
	if nbf.After(exp) || iat.After(exp) || exp.Sub(iat) > MaxCapabilityTTL {
		return fmt.Errorf("%w: invalid or excessive token lifetime", ErrTokenMalformed)
	}
	return nil
}

// EncodeToken serializes a signed capability token deterministically as JSON.
func EncodeToken(tok Token) ([]byte, error) {
	if err := ValidateTokenStructure(tok); err != nil {
		return nil, err
	}
	return json.MarshalIndent(tok, "", "  ")
}

// VerifySignatureAndTimeOnly checks structure, optional outer scope bindings, timestamps,
// and Ed25519ctx signature without recomputing ActionDigest (for standalone CLI verification).
func VerifySignatureAndTimeOnly(tok Token, kr *keyring.Store, audience, sessionID, domain, policyDigest string, now time.Time) error {
	if kr == nil {
		return errors.New("capability: trusted keyring store is required")
	}
	if err := ValidateTokenStructure(tok); err != nil {
		return err
	}
	if domain != "" && tok.Domain != domain {
		return fmt.Errorf("%w: got %q want %q", ErrDomainMismatch, tok.Domain, domain)
	}
	if audience != "" && tok.Audience != audience {
		return fmt.Errorf("%w: got %q want %q", ErrAudienceMismatch, tok.Audience, audience)
	}
	if sessionID != "" && tok.SessionID != sessionID {
		return fmt.Errorf("%w: got %q want %q", ErrSessionMismatch, tok.SessionID, sessionID)
	}
	if policyDigest != "" && tok.PolicyDigest != policyDigest {
		return fmt.Errorf("%w: got %q want %q", ErrPolicyMismatch, tok.PolicyDigest, policyDigest)
	}
	return verifyTimestampsAndSignature(tok, kr, now)
}

func verifyTimestampsAndSignature(tok Token, kr *keyring.Store, now time.Time) error {
	nowUTC := now.UTC()
	nbf, _ := time.Parse(time.RFC3339Nano, tok.NotBeforeUTC)
	exp, _ := time.Parse(time.RFC3339Nano, tok.ExpiresAtUTC)
	if nowUTC.Before(nbf) {
		return ErrTokenNotYetValid
	}
	if !nowUTC.Before(exp) {
		return ErrTokenExpired
	}

	sig, err := base64.StdEncoding.DecodeString(tok.SignatureB64)
	if err != nil {
		return fmt.Errorf("%w: signature base64: %v", ErrSignatureInvalid, err)
	}
	canon, err := canonicalTokenPayload(tok)
	if err != nil {
		return err
	}
	if _, err := kr.Verify(tok.Issuer, tok.KeyID, tok.Algorithm, tok.Context, canon, sig, false); err != nil {
		return fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	return nil
}

// VerifyExpectation defines supervisor-asserted scope requirements for VerifyToken.
type VerifyExpectation struct {
	Audience             string
	SessionID            string
	Domain               string
	PolicyDigest         string
	ServerID             string
	ToolName             string
	ToolFingerprint      string
	PlanDigest           string
	SandboxProfileDigest string
	Action               ActionSpec
}

// VerifyToken checks structure, Ed25519ctx signature against kr, timestamps against now,
// exact scope bindings, and recomputes the canonical ActionDigest internally.
func VerifyToken(tok Token, kr *keyring.Store, expect VerifyExpectation, now time.Time) error {
	if kr == nil {
		return errors.New("capability: trusted keyring store is required")
	}
	if err := ValidateTokenStructure(tok); err != nil {
		return err
	}
	if expect.Domain != "" && tok.Domain != expect.Domain {
		return fmt.Errorf("%w: got %q want %q", ErrDomainMismatch, tok.Domain, expect.Domain)
	}
	if expect.Audience != "" && tok.Audience != expect.Audience {
		return fmt.Errorf("%w: got %q want %q", ErrAudienceMismatch, tok.Audience, expect.Audience)
	}
	if expect.SessionID != "" && tok.SessionID != expect.SessionID {
		return fmt.Errorf("%w: got %q want %q", ErrSessionMismatch, tok.SessionID, expect.SessionID)
	}
	if expect.PolicyDigest != "" && tok.PolicyDigest != expect.PolicyDigest {
		return fmt.Errorf("%w: got %q want %q", ErrPolicyMismatch, tok.PolicyDigest, expect.PolicyDigest)
	}
	if expect.ServerID != "" && tok.ServerID != expect.ServerID {
		return fmt.Errorf("%w: server_id mismatch", ErrScopeMismatch)
	}
	if expect.ToolName != "" && tok.ToolName != expect.ToolName {
		return fmt.Errorf("%w: tool_name mismatch", ErrScopeMismatch)
	}
	if expect.ToolFingerprint != "" && tok.ToolFingerprint != expect.ToolFingerprint {
		return fmt.Errorf("%w: tool_fingerprint mismatch", ErrScopeMismatch)
	}
	if expect.PlanDigest != "" && tok.PlanDigest != expect.PlanDigest {
		return fmt.Errorf("%w: plan_digest mismatch", ErrScopeMismatch)
	}
	if expect.SandboxProfileDigest != "" && tok.SandboxProfileDigest != expect.SandboxProfileDigest {
		return fmt.Errorf("%w: sandbox_profile_digest mismatch", ErrScopeMismatch)
	}

	if err := verifyTimestampsAndSignature(tok, kr, now); err != nil {
		return err
	}

	// Recompute canonical ActionDigest inside the authorization boundary.
	action := expect.Action
	action.Domain = tok.Domain
	action.SessionID = tok.SessionID
	action.PolicyDigest = tok.PolicyDigest
	if action.ActionSalt == "" {
		action.ActionSalt = tok.ActionSalt
	}
	wantActionDigest, err := ComputeActionDigest(action)
	if err != nil {
		return err
	}
	if len(tok.ActionDigest) != len(wantActionDigest) ||
		subtle.ConstantTimeCompare([]byte(tok.ActionDigest), []byte(wantActionDigest)) != 1 {
		return ErrActionMismatch
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
