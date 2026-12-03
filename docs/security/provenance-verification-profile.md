# KERNVEIL Provenance Verification Profile (Mission 06)

**Status:** Active (`internal/provenance`)  
**Zero Implicit Trust Rule:** KERNVEIL NEVER claims cryptographic verification without a cryptographically rooted, offline-verifiable trust chain matching exact artifact digests.

---

## 1. Supported Verification Paths

| Input Format | Verification Behavior | Requirement / Trust Root |
|---|---|---|
| Raw DSSE Envelope (`application/vnd.in-toto+json` + Ed25519) | **Cryptographically Verified** (`PROVENANCE_VERIFIED_TRUSTED_SIGNER`) | Explicit Ed25519 public key in `KeyedAttestationProvider.TrustedKeys`, matching `subject.digest`, `predicateType`, `builderId` (`externalParameters.builderId` or SLSA v1 `runDetails.builder.id`), and optional `allowed_source_repos`. |
| PyPI PEP 740 (`version: 1`, `attestation_bundles`) wrapping keyed DSSE | **Cryptographically Verified** | Unwraps `attestation_bundles[].attestations[].envelope` and enforces `publisher.repository`, `predicateType`, `builderId`, and strongest artifact digest. |
| PyPI PEP 740 / Sigstore Bundle (`application/vnd.dev.sigstore.bundle*` with Fulcio/Rekor OIDC material) | **Fail-Closed `PROVENANCE_VERIFIER_UNSUPPORTED`** (or `PROVENANCE_SUBJECT_MISMATCH` if subject digest mismatches) | Full Fulcio X.509 certificate-chain + Rekor inclusion/SET transparency-log verification is intentionally NOT fabricated without configured TUF/Sigstore roots (`sigstore-go`). Policies setting `require_provenance: true` fail closed. |
| Missing / Malformed / Tampered Envelope | **Fail-Closed** (`PROVENANCE_ABSENT`, `PROVENANCE_MALFORMED`, `PROVENANCE_INVALID_SIGNATURE`, `PROVENANCE_UNTRUSTED_SIGNER`, `PROVENANCE_SUBJECT_MISMATCH`, `PROVENANCE_POLICY_MISMATCH`) | Strict bounds (`1 MiB` max envelope, `DisallowUnknownFields`, max 8 signatures, max 16 subjects/bundles). |

---

## 2. SLSA v1.x & Source Repository Claim Enforcement

`KeyedAttestationProvider` inspects both:
- `predicate.runDetails.builder.id` (SLSA v1.0 / GitHub Actions provenance) and `predicate.buildDefinition.externalParameters.builderId`
- `predicate.buildDefinition.externalParameters.workflow.repository` / `.source` and PEP 740 `publisher.repository`

If `Expected.AllowedSourceRepos` is specified, any mismatch denies fail closed with `PROVENANCE_POLICY_MISMATCH`.
