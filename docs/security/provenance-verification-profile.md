# Runtime Provenance Verification Profile (`M08-006`, `M08-008`)

**Component:** `internal/provenance` (`SigstoreProvider` + `KeyedAttestationProvider`)

## 1. Explicit Verification Pipeline Stages (`M08-008`)

1. **Bundle Parsing (`parseUntrustedSigstoreOrPEP740`):** Rejects empty/oversized (`> 2 MiB`) or malformed payloads; parses `.sigstore.json` protobuf JSON bundles (`v0.1`–`v0.3`) and unwraps PyPI PEP 740 `attestation_bundles` carrying `verification_material` + `envelope`.
2. **Root Resolution (`TrustRootStore.ActiveTrustedMaterial`):** Loads active non-expired, non-revoked `TrustedRoot` strictly from operator store (`nil` store returns `StatusUnsupported`).
3. **Policy Pre-Checks:** Fails closed (`StatusPolicyMismatch`) unless `Expected.Digests` (strongest algorithm wins: `sha512 > sha256`) AND explicit `AllowedOIDCIssuers` + `AllowedCertificateSANs` are configured. Never calls `WithoutIdentitiesUnsafe()` or `WithoutArtifactUnsafe()`.
4. **Cryptographic & Transparency Verification (`sigstore-go/pkg/verify`):** Enforces Fulcio CA X.509 certificate chaining, `>= 1` Signed Certificate Timestamp (`SCT`), `>= 1` Rekor transparency log SET/inclusion proof, `>= 1` observer timestamp, DSSE/blob signature integrity, OIDC issuer match, certificate SAN exact/regex match, and exact artifact digest binding.
5. **Attestation Predicate Interpretation:** Extracts in-toto `Statement.PredicateType`, SLSA `runDetails.builder.id` / `externalParameters`, `SourceRepositoryURI`, and `BuildSignerURI` workflow refs.
6. **Independent Policy Evaluation:** Enforces `RequireGitHubHostedRunner`, `PredicateTypes`, `BuilderIDs`, `AllowedSourceRepos`, and `AllowedWorkflows` independently of cryptographic validity (a validly signed attestation from an unauthorized repository or workflow returns `StatusPolicyMismatch`).

## 2. Supported Profiles vs Unsupported Boundaries

- **Rooted Sigstore v0.1–v0.3 & PEP 740 Profile (`sigstore-rooted-v1`):** Supported for offline verification against `TrustRootStore` (`Fulcio + Rekor SCT/Tlog + OIDC SAN/Issuer + DSSE/Blob digest + SLSA v1/v0.2 claims`).
- **Keyed Local Ed25519 DSSE Profile (`keyed-dsse-ed25519`):** Supported for local pinned Ed25519 keyrings (`KeyedAttestationProvider`), optionally delegating Fulcio/Sigstore bundles when wired with `SigstoreProvider`.
- **Limitations:** Private/self-hosted Sigstore deployments without an operator-initialized `TrustRootStore`, bundles lacking SCTs or Rekor transparency inclusion evidence, and arbitrary third-party attestation predicate schemas not in `SLSA` / `in-toto` fail closed (`StatusUnsupported`, `StatusUntrustedSigner`, or `StatusPolicyMismatch`). Presence of a SLSA provenance predicate does NOT automatically confer SLSA Build L2/L3 certification labels.
