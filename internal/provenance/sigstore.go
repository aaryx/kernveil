package provenance

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aaryx/kernveil/internal/artifact"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
)

// SigstoreProvider verifies Sigstore protobuf JSON bundles (.sigstore.json) and
// PEP 740 Fulcio/Rekor attestation bundles strictly against a versioned TrustRootStore
// and caller-specified OIDC issuer + certificate identity policies.
type SigstoreProvider struct {
	RootStore                 *TrustRootStore
	Now                       func() time.Time
	AllowHistoricalRootID     string
	SCTThreshold              int
	TlogThreshold             int
	ObserverTimeThreshold     int
	MaxEnvelopeBytes          int
	AllowedPredicateTypes     []string
	AllowedBuilders           []string
	AllowedOIDCIssuers        []string
	AllowedCertificateSANs    []string
	RequireGitHubHostedRunner bool
}

// ID returns the canonical provider identifier.
func (s *SigstoreProvider) ID() string { return "sigstore-rooted-v1" }

func (s *SigstoreProvider) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Verify verifies a Sigstore JSON bundle or PEP 740 bundle against the configured TrustRootStore.
func (s *SigstoreProvider) Verify(_ context.Context, raw []byte, exp Expected) (Result, error) {
	return s.verifyWithProfile(raw, exp)
}

func (s *SigstoreProvider) verifyWithProfile(raw []byte, exp Expected) (Result, error) {
	res := Result{Provider: s.ID()}
	if len(raw) == 0 {
		res.Status = StatusAbsent
		res.Explanation = "no provenance bundle supplied"
		return res, nil
	}
	maxBytes := s.MaxEnvelopeBytes
	if maxBytes <= 0 {
		maxBytes = 2 << 20 // 2 MiB
	}
	if len(raw) > maxBytes {
		res.Status = StatusMalformed
		res.Explanation = fmt.Sprintf("provenance bundle exceeds %d byte bound", maxBytes)
		return res, nil
	}

	// Stage 1: Parse untrusted bundle or PEP 740 wrapper cleanly without trusting embedded material.
	parsedBundle, pepPublisherRepo, err := parseUntrustedSigstoreOrPEP740(raw)
	if err != nil {
		res.Status = StatusMalformed
		res.Explanation = err.Error()
		return res, nil
	}

	// Stage 2: Load caller-owned TrustedRoot from store (never from the untrusted bundle).
	if s == nil || s.RootStore == nil {
		res.Status = StatusUnsupported
		res.Explanation = "sigstore trust root store is not configured; failing closed"
		return res, nil
	}
	trustedMat, rootRec, err := s.RootStore.ActiveTrustedMaterial(s.nowUTC(), s.AllowHistoricalRootID)
	if err != nil {
		res.Status = StatusUntrustedSigner
		res.Explanation = fmt.Sprintf("trust root unavailable or invalid: %v", err)
		return res, nil
	}

	// Stage 3: Require explicit expected digest and explicit OIDC issuer + certificate identity policy.
	if len(exp.Digests) == 0 {
		res.Status = StatusPolicyMismatch
		res.Explanation = "provenance verification requires an expected artifact digest"
		return res, nil
	}
	strongestAlgo, strongestHex := selectStrongestDigest(exp.Digests)
	digestBytes, err := hex.DecodeString(strongestHex)
	if err != nil || len(digestBytes) == 0 {
		res.Status = StatusPolicyMismatch
		res.Explanation = "invalid expected artifact hex digest"
		return res, nil
	}

	issuers := mergeNonEmpty(exp.AllowedOIDCIssuers, s.AllowedOIDCIssuers)
	sans := mergeNonEmpty(exp.AllowedCertificateSANs, s.AllowedCertificateSANs)
	if len(issuers) == 0 || len(sans) == 0 {
		res.Status = StatusPolicyMismatch
		res.Explanation = "rooted Sigstore verification requires explicit allowed OIDC issuer and certificate identity (fail-closed)"
		return res, nil
	}

	sctThresh := s.SCTThreshold
	if sctThresh < 1 {
		sctThresh = 1
	}
	tlogThresh := s.TlogThreshold
	if tlogThresh < 1 {
		tlogThresh = 1
	}
	obsThresh := s.ObserverTimeThreshold
	if obsThresh < 1 {
		obsThresh = 1
	}

	verifier, err := verify.NewVerifier(
		trustedMat,
		verify.WithSignedCertificateTimestamps(sctThresh),
		verify.WithTransparencyLog(tlogThresh),
		verify.WithObserverTimestamps(obsThresh),
	)
	if err != nil {
		res.Status = StatusUnsupported
		res.Explanation = fmt.Sprintf("construct sigstore verifier: %v", err)
		return res, nil
	}

	// Stage 4: Cryptographic, Fulcio chain, SCT, Rekor transparency log, timestamp, identity, and subject digest check.
	var verifiedResult *verify.VerificationResult
	var lastVerifyErr error
	for _, issuer := range issuers {
		for _, san := range sans {
			certID, idErr := newIdentityMatcher(issuer, san)
			if idErr != nil {
				res.Status = StatusPolicyMismatch
				res.Explanation = fmt.Sprintf("invalid certificate identity matcher: %v", idErr)
				return res, nil
			}
			pb := verify.NewPolicy(
				verify.WithArtifactDigest(strongestAlgo, digestBytes),
				verify.WithCertificateIdentity(certID),
			)
			vr, verr := verifier.Verify(parsedBundle, pb)
			if verr == nil {
				verifiedResult = vr
				break
			}
			lastVerifyErr = verr
		}
		if verifiedResult != nil {
			break
		}
	}
	if verifiedResult == nil {
		res.Status = classifySigstoreVerifyError(lastVerifyErr)
		res.Explanation = fmt.Sprintf("rooted sigstore verification failed against root %q v%d: %v", rootRec.RootID, rootRec.Version, lastVerifyErr)
		return res, nil
	}

	// Stage 5: Extract verified signer identity, leaf certificate OID extensions, subject, and statement claims.
	var leafExtIssuer, leafRepo, leafRunnerEnv, leafBuildSignerURI, leafBuildConfigURI string
	if verifiedResult.Signature != nil && verifiedResult.Signature.Certificate != nil {
		cert := verifiedResult.Signature.Certificate
		res.SignerID = cert.SubjectAlternativeName
		leafExtIssuer = cert.Extensions.Issuer
		leafRepo = strings.TrimSpace(cert.Extensions.SourceRepositoryURI)
		leafRunnerEnv = strings.TrimSpace(cert.Extensions.RunnerEnvironment)
		leafBuildSignerURI = strings.TrimSpace(cert.Extensions.BuildSignerURI)
		leafBuildConfigURI = strings.TrimSpace(cert.Extensions.BuildConfigURI)
		if leafRepo != "" {
			res.SourceRepo = leafRepo
		}
	}
	if res.SignerID == "" && verifiedResult.VerifiedIdentity != nil {
		if sanVal := verifiedResult.VerifiedIdentity.SubjectAlternativeName.SubjectAlternativeName; sanVal != "" {
			res.SignerID = sanVal
		} else {
			res.SignerID = verifiedResult.VerifiedIdentity.SubjectAlternativeName.Regexp.String()
		}
	}
	_ = leafExtIssuer
	if res.SourceRepo == "" {
		res.SourceRepo = pepPublisherRepo
	}
	res.SubjectDigest = strings.ToLower(strongestAlgo) + ":" + strings.ToLower(strongestHex)

	if verifiedResult.Statement != nil {
		res.PredicateType = verifiedResult.Statement.PredicateType
		stmtJSON, merr := protojson.Marshal(verifiedResult.Statement)
		if merr == nil {
			var parsedStmt intotoStatement
			if json.Unmarshal(stmtJSON, &parsedStmt) == nil {
				if bID := extractBuilderID(parsedStmt); bID != "" {
					res.BuilderID = bID
				}
				if sRepo := extractSourceRepo(parsedStmt); sRepo != "" && res.SourceRepo == "" {
					res.SourceRepo = sRepo
				}
			}
		}
	}

	// Stage 6: Policy evaluation strictly independent from cryptographic signature check.
	if s.RequireGitHubHostedRunner {
		if leafRunnerEnv != "github-hosted" {
			res.Status = StatusPolicyMismatch
			res.Explanation = fmt.Sprintf("runner_environment %q is not github-hosted", leafRunnerEnv)
			return res, nil
		}
	}

	allowedPreds := mergeNonEmpty(exp.PredicateTypes, s.AllowedPredicateTypes)
	if len(allowedPreds) > 0 && !contains(allowedPreds, res.PredicateType) {
		res.Status = StatusPolicyMismatch
		res.Explanation = fmt.Sprintf("predicate type %q is not permitted by provenance policy", res.PredicateType)
		return res, nil
	}
	allowedBuilders := mergeNonEmpty(exp.BuilderIDs, s.AllowedBuilders)
	if len(allowedBuilders) > 0 && !contains(allowedBuilders, res.BuilderID) {
		res.Status = StatusPolicyMismatch
		res.Explanation = fmt.Sprintf("builder identity %q is not permitted by provenance policy", res.BuilderID)
		return res, nil
	}
	if err := enforceSourceRepo(res.SourceRepo, exp.AllowedSourceRepos); err != nil {
		res.Status = StatusPolicyMismatch
		res.Explanation = err.Error()
		return res, nil
	}
	if len(exp.AllowedWorkflows) > 0 {
		workflow := leafBuildSignerURI
		if workflow == "" {
			workflow = leafBuildConfigURI
		}
		if workflow == "" || !matchesAnyPrefixOrExact(workflow, exp.AllowedWorkflows) {
			res.Status = StatusPolicyMismatch
			res.Explanation = fmt.Sprintf("workflow identity %q is not allowed by provenance policy", workflow)
			return res, nil
		}
	}

	res.Status = StatusVerified
	res.Verified = true
	res.Explanation = fmt.Sprintf("Sigstore bundle verified against active trust root %q (v%d), Fulcio SCT, Rekor Tlog, OIDC issuer/SAN identity, and %s subject digest",
		rootRec.RootID, rootRec.Version, res.SubjectDigest)
	return res, nil
}

func newIdentityMatcher(issuer, san string) (verify.CertificateIdentity, error) {
	if strings.HasPrefix(san, "regex:") {
		return verify.NewShortCertificateIdentity(issuer, "", "", strings.TrimPrefix(san, "regex:"))
	}
	return verify.NewShortCertificateIdentity(issuer, "", san, "")
}

func parseUntrustedSigstoreOrPEP740(raw []byte) (*bundle.Bundle, string, error) {
	var probe struct {
		Version            int             `json:"version"`
		MediaType          string          `json:"mediaType"`
		AttestationBundles json.RawMessage `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, "", fmt.Errorf("invalid provenance JSON: %w", err)
	}

	// Raw Sigstore bundle (.sigstore.json)
	if strings.Contains(probe.MediaType, "sigstore.bundle") {
		var b bundle.Bundle
		if err := b.UnmarshalJSON(raw); err != nil {
			return nil, "", fmt.Errorf("invalid sigstore bundle: %w", err)
		}
		return &b, "", nil
	}

	// PEP 740 wrapper carrying verification_material + dsse envelope
	if probe.Version == 1 && len(probe.AttestationBundles) > 0 {
		var pep PEP740Provenance
		if err := strictUnmarshal(raw, &pep); err != nil {
			return nil, "", fmt.Errorf("invalid PEP 740 provenance: %w", err)
		}
		if len(pep.AttestationBundles) == 0 || len(pep.AttestationBundles) > 16 {
			return nil, "", fmt.Errorf("PEP 740 attestation_bundles count invalid (%d)", len(pep.AttestationBundles))
		}
		for _, ab := range pep.AttestationBundles {
			for _, attRaw := range ab.Attestations {
				var wrap pep740StatementWrapper
				if err := json.Unmarshal(attRaw, &wrap); err == nil && len(wrap.VerificationMaterial) > 0 && len(wrap.Envelope) > 0 {
					rewrapped, merr := json.Marshal(struct {
						MediaType            string          `json:"mediaType"`
						VerificationMaterial json.RawMessage `json:"verificationMaterial"`
						DSSEEnvelope         json.RawMessage `json:"dsseEnvelope"`
					}{
						MediaType:            "application/vnd.dev.sigstore.bundle.v0.3+json",
						VerificationMaterial: wrap.VerificationMaterial,
						DSSEEnvelope:         wrap.Envelope,
					})
					if merr != nil {
						return nil, "", fmt.Errorf("encode PEP 740 sigstore bundle: %w", merr)
					}
					var b bundle.Bundle
					if err := b.UnmarshalJSON(rewrapped); err != nil {
						return nil, "", fmt.Errorf("construct sigstore bundle from PEP 740: %w", err)
					}
					return &b, ab.Publisher.Repository, nil
				}
			}
		}
		return nil, "", fmt.Errorf("PEP 740 bundle lacks Fulcio/Rekor verification_material")
	}

	return nil, "", fmt.Errorf("unsupported bundle format: expected Sigstore bundle mediaType or PEP 740 provenance")
}

func selectStrongestDigest(digests []artifact.Digest) (string, string) {
	bestRank := -1
	bestAlgo := ""
	bestHex := ""
	for _, d := range digests {
		if d.Rank() > bestRank {
			bestRank = d.Rank()
			bestAlgo = strings.ToLower(strings.TrimSpace(d.Algorithm))
			bestHex = strings.ToLower(strings.TrimSpace(d.Hex))
		}
	}
	return bestAlgo, bestHex
}

func classifySigstoreVerifyError(err error) Status {
	if err == nil {
		return StatusVerified
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "digest") || strings.Contains(msg, "subject"):
		return StatusSubjectMismatch
	case strings.Contains(msg, "certificate identity") || strings.Contains(msg, "san") || strings.Contains(msg, "issuer"):
		return StatusUntrustedSigner
	case strings.Contains(msg, "invalid signature") || strings.Contains(msg, "verification failed") || strings.Contains(msg, "signature"):
		return StatusInvalidSignature
	case strings.Contains(msg, "transparency") || strings.Contains(msg, "tlog") || strings.Contains(msg, "sct") || strings.Contains(msg, "x509"):
		return StatusUntrustedSigner
	default:
		return StatusUnverified
	}
}

func mergeNonEmpty(a, b []string) []string {
	if len(a) > 0 {
		return a
	}
	return b
}

func matchesAnyPrefixOrExact(val string, allowed []string) bool {
	for _, item := range allowed {
		if item == val || strings.HasPrefix(val, item+"@") {
			return true
		}
	}
	return false
}
