// Package provenance implements a fail-closed provenance-verification boundary.
//
// Two providers exist:
//
//   - UnsupportedProvider: the honest default. It never verifies anything and
//     reports StatusUnsupported, so any policy requiring verified provenance denies.
//   - KeyedAttestationProvider: verifies a local DSSE-style envelope carrying an
//     in-toto Statement whose signature is a raw Ed25519 key from an explicitly
//     configured trust root, and whose subject digest must match the artifact.
//
// This is NOT Sigstore and does NOT claim Sigstore, Rekor, Fulcio, transparency-log
// or SLSA conformance. It is a narrow, independently testable verification profile
// documented in docs/security/provenance-verification-contract.md. Sigstore bundles
// are accepted only when a maintained verifier is added; until then they are
// classified unsupported and fail closed under a requiring policy.
package provenance

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aaryx/kernveil/internal/artifact"
)

// Status is the classification of one provenance verification attempt.
type Status string

const (
	StatusAbsent           Status = "PROVENANCE_ABSENT"
	StatusUnsupported      Status = "PROVENANCE_VERIFIER_UNSUPPORTED"
	StatusUnverified       Status = "PROVENANCE_PRESENT_UNVERIFIED"
	StatusMalformed        Status = "PROVENANCE_MALFORMED"
	StatusInvalidSignature Status = "PROVENANCE_INVALID_SIGNATURE"
	StatusUntrustedSigner  Status = "PROVENANCE_UNTRUSTED_SIGNER"
	StatusSubjectMismatch  Status = "PROVENANCE_SUBJECT_MISMATCH"
	StatusPolicyMismatch   Status = "PROVENANCE_POLICY_MISMATCH"
	StatusVerified         Status = "PROVENANCE_VERIFIED_TRUSTED_SIGNER"
)

// Expected binds the verification request to the artifact and trust policy.
type Expected struct {
	Ecosystem string            `json:"ecosystem"`
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	Digests   []artifact.Digest `json:"digests"`
	// PredicateTypes, when non-empty, restricts accepted statement predicate types.
	PredicateTypes []string `json:"predicate_types,omitempty"`
	// BuilderIDs, when non-empty, restricts accepted builder identities.
	BuilderIDs []string `json:"builder_ids,omitempty"`
	// AllowedSourceRepos, when non-empty, restricts accepted SLSA/PEP 740 source repositories.
	AllowedSourceRepos []string `json:"allowed_source_repos,omitempty"`
	// AllowedOIDCIssuers restricts accepted Fulcio OIDC certificate issuers.
	AllowedOIDCIssuers []string `json:"allowed_oidc_issuers,omitempty"`
	// AllowedCertificateSANs restricts accepted Fulcio SAN values (or "regex:<expr>").
	AllowedCertificateSANs []string `json:"allowed_certificate_sans,omitempty"`
	// AllowedWorkflows restricts accepted GitHub workflow URIs / refs.
	AllowedWorkflows []string `json:"allowed_workflows,omitempty"`
}

// Result is deterministic evidence for one verification attempt.
type Result struct {
	Status        Status `json:"status"`
	Verified      bool   `json:"verified"`
	Provider      string `json:"provider"`
	SignerID      string `json:"signer_id,omitempty"`
	PredicateType string `json:"predicate_type,omitempty"`
	BuilderID     string `json:"builder_id,omitempty"`
	SourceRepo    string `json:"source_repo,omitempty"`
	SubjectDigest string `json:"subject_digest,omitempty"`
	Explanation   string `json:"explanation,omitempty"`
}

// Provider verifies an attestation envelope for an expected artifact identity.
type Provider interface {
	ID() string
	// Verify accepts the raw registry/attestation service response.
	Verify(ctx context.Context, envelope []byte, exp Expected) (Result, error)
}

// UnsupportedProvider is the default fail-closed provider.
type UnsupportedProvider struct {
	Reason string
}

// ID returns the provider identifier.
func (u UnsupportedProvider) ID() string { return "unsupported" }

// Verify always reports unsupported. It never returns a verified result.
func (u UnsupportedProvider) Verify(_ context.Context, envelope []byte, _ Expected) (Result, error) {
	reason := u.Reason
	if strings.TrimSpace(reason) == "" {
		reason = "no independent provenance verifier is configured; Sigstore/in-toto verification is not implemented in Mission 02"
	}
	status := StatusUnsupported
	if len(envelope) == 0 {
		status = StatusAbsent
	}
	return Result{Status: status, Verified: false, Provider: u.ID(), Explanation: reason}, nil
}

// KeyedAttestationProvider verifies Ed25519-signed DSSE envelopes against an
// explicitly configured set of trusted public keys.
type KeyedAttestationProvider struct {
	// TrustedKeys maps keyid -> Ed25519 public key.
	TrustedKeys map[string]ed25519.PublicKey
	// AllowedPredicateTypes restricts in-toto predicate types when non-empty.
	AllowedPredicateTypes []string
	// AllowedBuilders restricts builder identities when non-empty.
	AllowedBuilders []string
	// MaxEnvelopeBytes bounds the raw envelope (default 1 MiB).
	MaxEnvelopeBytes int
	// Sigstore, when non-nil and backed by a trusted TrustRootStore, enables rooted
	// Fulcio/Rekor verification in VerifyBundle for Sigstore and PEP 740 bundles.
	Sigstore *SigstoreProvider
}

// ID returns the provider identifier.
func (k *KeyedAttestationProvider) ID() string { return "keyed-dsse-ed25519" }

// ParseTrustedKeyHex decodes a hex-encoded Ed25519 public key.
func ParseTrustedKeyHex(id, value string) (string, ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return "", nil, fmt.Errorf("decode trusted key %q: %w", id, err)
	}
	return id, ed25519.PublicKey(raw), nil
}

type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

type intotoStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		BuildDefinition struct {
			ExternalParameters struct {
				BuilderID string `json:"builderId"`
				Source    string `json:"source,omitempty"`
				Workflow  struct {
					Repository string `json:"repository,omitempty"`
					Path       string `json:"path,omitempty"`
					Ref        string `json:"ref,omitempty"`
				} `json:"workflow,omitempty"`
			} `json:"externalParameters"`
			BuildType string `json:"buildType"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id,omitempty"`
			} `json:"builder,omitempty"`
		} `json:"runDetails,omitempty"`
	} `json:"predicate"`
}

// Verify checks the envelope signature, trust root, statement digest binding,
// predicate type and builder identity. Any failure is explicit and never verified.
func (k *KeyedAttestationProvider) Verify(_ context.Context, envelope []byte, exp Expected) (Result, error) {
	res := Result{Provider: k.ID()}
	if len(envelope) == 0 {
		res.Status = StatusAbsent
		res.Explanation = "no attestation envelope supplied"
		return res, nil
	}
	max := k.MaxEnvelopeBytes
	if max <= 0 {
		max = 1 << 20
	}
	if len(envelope) > max {
		res.Status = StatusMalformed
		res.Explanation = fmt.Sprintf("attestation envelope exceeds %d bytes", max)
		return res, nil
	}
	if len(exp.Digests) == 0 {
		res.Status = StatusPolicyMismatch
		res.Explanation = "provenance verification requires an expected artifact digest"
		return res, nil
	}
	if len(k.TrustedKeys) == 0 {
		res.Status = StatusUntrustedSigner
		res.Explanation = "no trusted provenance keys configured"
		return res, nil
	}

	var env dsseEnvelope
	if err := strictUnmarshal(envelope, &env); err != nil {
		res.Status = StatusMalformed
		res.Explanation = "invalid DSSE envelope: " + err.Error()
		return res, nil
	}
	if strings.TrimSpace(env.PayloadType) == "" || len(env.PayloadType) > 256 {
		res.Status = StatusMalformed
		res.Explanation = "invalid DSSE payloadType"
		return res, nil
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > 8 {
		res.Status = StatusMalformed
		res.Explanation = "DSSE envelope must carry between 1 and 8 signatures"
		return res, nil
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		payload, err = base64.RawStdEncoding.DecodeString(env.Payload)
	}
	if err != nil {
		res.Status = StatusMalformed
		res.Explanation = "invalid DSSE payload encoding"
		return res, nil
	}
	if len(payload) == 0 || len(payload) > max {
		res.Status = StatusMalformed
		res.Explanation = "DSSE payload is empty or oversized"
		return res, nil
	}

	pae := preAuthEncoding(env.PayloadType, payload)
	trusted := false
	for _, sig := range env.Signatures {
		key, ok := k.TrustedKeys[sig.KeyID]
		if !ok {
			continue
		}
		rawSig, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil {
			rawSig, err = base64.RawStdEncoding.DecodeString(sig.Sig)
		}
		if err != nil || len(rawSig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(key, pae, rawSig) {
			trusted = true
			res.SignerID = sig.KeyID
			break
		}
	}
	if !trusted {
		// Distinguish "a trusted key exists but the signature is bad" from "no
		// configured key signed this envelope".
		anyKnown := false
		for _, sig := range env.Signatures {
			if _, ok := k.TrustedKeys[sig.KeyID]; ok {
				anyKnown = true
			}
		}
		if anyKnown {
			res.Status = StatusInvalidSignature
			res.Explanation = "signature from a configured key did not verify"
		} else {
			res.Status = StatusUntrustedSigner
			res.Explanation = "no signature was produced by a configured trusted key"
		}
		return res, nil
	}

	var stmt intotoStatement
	if err := strictUnmarshal(payload, &stmt); err != nil {
		res.Status = StatusMalformed
		res.Explanation = "invalid in-toto statement: " + err.Error()
		return res, nil
	}
	res.PredicateType = stmt.PredicateType
	res.BuilderID = extractBuilderID(stmt)
	res.SourceRepo = extractSourceRepo(stmt)

	if stmt.PredicateType == "" || len(stmt.Subject) == 0 || len(stmt.Subject) > 16 {
		res.Status = StatusMalformed
		res.Explanation = "statement lacks predicateType or bounded subject list"
		return res, nil
	}
	if len(k.AllowedPredicateTypes) > 0 && !contains(k.AllowedPredicateTypes, stmt.PredicateType) {
		res.Status = StatusPolicyMismatch
		res.Explanation = "predicate type is not allowed by the configured trust policy"
		return res, nil
	}
	if len(k.AllowedBuilders) > 0 && !contains(k.AllowedBuilders, res.BuilderID) {
		res.Status = StatusPolicyMismatch
		res.Explanation = "builder identity is not allowed by the configured trust policy"
		return res, nil
	}
	if err := enforceSourceRepo(res.SourceRepo, exp.AllowedSourceRepos); err != nil {
		res.Status = StatusPolicyMismatch
		res.Explanation = err.Error()
		return res, nil
	}

	// The subject digest must match one of the artifact's expected digests. The
	// strongest expected digest is authoritative.
	if matched, subDigest := matchStrongestDigest(stmt, exp.Digests); matched {
		res.SubjectDigest = subDigest
	} else {
		res.Status = StatusSubjectMismatch
		res.Explanation = "attestation subject digest does not match the verified artifact digest"
		return res, nil
	}

	res.Status = StatusVerified
	res.Verified = true
	res.Explanation = "Ed25519 DSSE signature verified against a configured trusted key and the subject digest matches the artifact"
	return res, nil
}

func extractBuilderID(stmt intotoStatement) string {
	if strings.TrimSpace(stmt.Predicate.RunDetails.Builder.ID) != "" {
		return strings.TrimSpace(stmt.Predicate.RunDetails.Builder.ID)
	}
	return strings.TrimSpace(stmt.Predicate.BuildDefinition.ExternalParameters.BuilderID)
}

func extractSourceRepo(stmt intotoStatement) string {
	if strings.TrimSpace(stmt.Predicate.BuildDefinition.ExternalParameters.Workflow.Repository) != "" {
		return strings.TrimSpace(stmt.Predicate.BuildDefinition.ExternalParameters.Workflow.Repository)
	}
	return strings.TrimSpace(stmt.Predicate.BuildDefinition.ExternalParameters.Source)
}

func enforceSourceRepo(got string, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	if strings.TrimSpace(got) == "" || !contains(allowed, got) {
		return fmt.Errorf("source repository %q is not allowed by configured provenance policy", got)
	}
	return nil
}

func subjectMatchesExpected(stmt intotoStatement, digests []artifact.Digest) bool {
	ok, _ := matchStrongestDigest(stmt, digests)
	return ok
}

func matchStrongestDigest(stmt intotoStatement, digests []artifact.Digest) (bool, string) {
	strongest := 0
	for _, d := range digests {
		if d.Rank() > strongest {
			strongest = d.Rank()
		}
	}
	for _, subj := range stmt.Subject {
		for algo, value := range subj.Digest {
			target := ""
			for _, d := range digests {
				if d.Algorithm == strings.ToLower(algo) && d.Rank() == strongest {
					target = d.Hex
				}
			}
			if target != "" && strings.EqualFold(strings.TrimSpace(value), target) {
				return true, strings.ToLower(algo) + ":" + strings.ToLower(value)
			}
		}
	}
	return false, ""
}

func preAuthEncoding(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), string(payload)))
}

func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return errors.New("trailing JSON data")
	}
	return nil
}

func contains(list []string, v string) bool {
	sorted := append([]string(nil), list...)
	sort.Strings(sorted)
	for _, item := range sorted {
		if item == v {
			return true
		}
	}
	return false
}
