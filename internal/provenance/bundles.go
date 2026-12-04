package provenance

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// PEP740Provenance models the PyPI PEP 740 /integrity/.../provenance response schema.
type PEP740Provenance struct {
	Version            int                 `json:"version"`
	AttestationBundles []PEP740Attestation `json:"attestation_bundles"`
}

// PEP740Attestation groups a publisher identity with one or more attestations.
type PEP740Attestation struct {
	Publisher    PEP740Publisher   `json:"publisher"`
	Attestations []json.RawMessage `json:"attestations"`
}

// PEP740Publisher identifies the CI/CD OIDC publisher metadata.
type PEP740Publisher struct {
	Kind        string `json:"kind"`
	Repository  string `json:"repository,omitempty"`
	Workflow    string `json:"workflow,omitempty"`
	Environment string `json:"environment,omitempty"`
}

type pep740StatementWrapper struct {
	Version              int             `json:"version"`
	VerificationMaterial json.RawMessage `json:"verification_material,omitempty"`
	Envelope             json.RawMessage `json:"envelope"`
}

type sigstoreBundleEnvelope struct {
	MediaType            string          `json:"mediaType"`
	VerificationMaterial json.RawMessage `json:"verificationMaterial,omitempty"`
	DSSEEnvelope         *dsseEnvelope   `json:"dsseEnvelope,omitempty"`
}

// VerifyBundle inspects PEP 740 or Sigstore JSON bundles alongside raw DSSE envelopes:
//   - If a raw DSSE envelope is supplied, delegates directly to KeyedAttestationProvider.Verify.
//   - If a PEP 740 provenance JSON document is supplied and carries a DSSE envelope signed by a
//     configured trusted Ed25519 key in k.TrustedKeys, verifies its signature, publisher claims,
//     SLSA builder/repository, and subject digest end-to-end.
//   - If a PEP 740 or Sigstore bundle relies on Fulcio/Rekor OIDC transparency without a local
//     verification root, extracts structural diagnostics cleanly and fails closed with
//     StatusUnsupported (never fakes verification).
func (k *KeyedAttestationProvider) VerifyBundle(ctx context.Context, raw []byte, exp Expected) (Result, error) {
	if len(raw) == 0 {
		return k.Verify(ctx, raw, exp)
	}
	max := k.MaxEnvelopeBytes
	if max <= 0 {
		max = 1 << 20
	}
	if len(raw) > max {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: fmt.Sprintf("attestation bundle exceeds %d bytes", max),
		}, nil
	}

	// Detect PEP 740 bundle shape.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: "invalid attestation JSON: " + err.Error(),
		}, nil
	}

	if _, isPEP740 := probe["attestation_bundles"]; isPEP740 {
		return k.verifyPEP740(ctx, raw, exp)
	}
	if _, isSigstore := probe["mediaType"]; isSigstore {
		if k != nil && k.Sigstore != nil && k.Sigstore.RootStore != nil {
			return k.Sigstore.Verify(ctx, raw, exp)
		}
		if _, hasDSSE := probe["dsseEnvelope"]; hasDSSE {
			return k.verifySigstoreBundle(raw, exp)
		}
	}
	return k.Verify(ctx, raw, exp)
}

func (k *KeyedAttestationProvider) verifyPEP740(ctx context.Context, raw []byte, exp Expected) (Result, error) {
	var pep PEP740Provenance
	if err := strictUnmarshal(raw, &pep); err != nil {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: "invalid PEP 740 provenance document: " + err.Error(),
		}, nil
	}
	if pep.Version != 1 || len(pep.AttestationBundles) == 0 {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: "PEP 740 provenance requires version=1 and non-empty attestation_bundles",
		}, nil
	}
	if len(pep.AttestationBundles) > 16 {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: "PEP 740 attestation_bundles exceeds bound (16)",
		}, nil
	}

	var lastResult Result
	sawFulcioOIDC := false
	for _, b := range pep.AttestationBundles {
		if len(exp.AllowedSourceRepos) > 0 && b.Publisher.Repository != "" {
			if !contains(exp.AllowedSourceRepos, b.Publisher.Repository) {
				lastResult = Result{
					Provider:    k.ID(),
					Status:      StatusPolicyMismatch,
					SourceRepo:  b.Publisher.Repository,
					Explanation: fmt.Sprintf("PEP 740 publisher repository %q is not allowed by policy", b.Publisher.Repository),
				}
				continue
			}
		}
		if len(b.Attestations) > 16 {
			return Result{
				Provider:    k.ID(),
				Status:      StatusMalformed,
				Explanation: "PEP 740 attestations per bundle exceeds bound (16)",
			}, nil
		}
		for _, attRaw := range b.Attestations {
			var wrap pep740StatementWrapper
			if err := json.Unmarshal(attRaw, &wrap); err == nil && len(wrap.Envelope) > 0 {
				if len(wrap.VerificationMaterial) > 0 {
					sawFulcioOIDC = true
				}
				res, err := k.Verify(ctx, wrap.Envelope, exp)
				if err != nil {
					return res, err
				}
				if res.SourceRepo == "" {
					res.SourceRepo = b.Publisher.Repository
				}
				if res.Verified {
					if err := enforceSourceRepo(res.SourceRepo, exp.AllowedSourceRepos); err != nil {
						res.Verified = false
						res.Status = StatusPolicyMismatch
						res.Explanation = err.Error()
						return res, nil
					}
					return res, nil
				}
				lastResult = res
				continue
			}
			// Fallback if attestation element itself is a raw DSSE envelope.
			res, err := k.Verify(ctx, attRaw, exp)
			if err != nil {
				return res, err
			}
			if res.SourceRepo == "" {
				res.SourceRepo = b.Publisher.Repository
			}
			if res.Verified {
				if err := enforceSourceRepo(res.SourceRepo, exp.AllowedSourceRepos); err != nil {
					res.Verified = false
					res.Status = StatusPolicyMismatch
					res.Explanation = err.Error()
					return res, nil
				}
				return res, nil
			}
			lastResult = res
		}
	}

	if sawFulcioOIDC && lastResult.Status == StatusUntrustedSigner {
		if k != nil && k.Sigstore != nil && k.Sigstore.RootStore != nil {
			return k.Sigstore.Verify(ctx, raw, exp)
		}
		lastResult.Status = StatusUnsupported
		lastResult.Verified = false
		lastResult.Explanation = "PEP 740 Fulcio/Rekor OIDC attestation requires offline TUF/Sigstore trust roots (not present in keyed-dsse profile); failing closed"
	}
	if lastResult.Status == "" {
		lastResult = Result{
			Provider:    k.ID(),
			Status:      StatusAbsent,
			Explanation: "PEP 740 bundle contained no verifiable attestations",
		}
	}
	return lastResult, nil
}

func (k *KeyedAttestationProvider) verifySigstoreBundle(raw []byte, exp Expected) (Result, error) {
	var b sigstoreBundleEnvelope
	if err := json.Unmarshal(raw, &b); err != nil || b.DSSEEnvelope == nil {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: "invalid Sigstore bundle payload",
		}, nil
	}
	payload, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	if err != nil {
		payload, err = base64.RawStdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	}
	if err != nil || len(payload) == 0 {
		return Result{
			Provider:    k.ID(),
			Status:      StatusMalformed,
			Explanation: "Sigstore bundle carries invalid DSSE payload",
		}, nil
	}
	var stmt intotoStatement
	if err := json.Unmarshal(payload, &stmt); err == nil {
		// Always check subject digest integrity first so a mismatched artifact digest
		// still surfaces StatusSubjectMismatch cleanly rather than masking spoofing.
		if len(exp.Digests) > 0 && len(stmt.Subject) > 0 && !subjectMatchesExpected(stmt, exp.Digests) {
			return Result{
				Provider:      k.ID(),
				Status:        StatusSubjectMismatch,
				PredicateType: stmt.PredicateType,
				BuilderID:     extractBuilderID(stmt),
				Explanation:   "Sigstore bundle subject digest does not match expected artifact digest",
			}, nil
		}
	}
	return Result{
		Provider:      k.ID(),
		Status:        StatusUnsupported,
		Verified:      false,
		PredicateType: stmt.PredicateType,
		BuilderID:     extractBuilderID(stmt),
		SourceRepo:    extractSourceRepo(stmt),
		Explanation:   "Sigstore Fulcio/Rekor transparency bundle requires online/TUF Sigstore root verification (no implicit unauthenticated trust); failing closed",
	}, nil
}

// Keep ed25519 import explicitly bound cleanly.
var _ ed25519.PublicKey
