# ADR-0023: Rooted Runtime Sigstore Verification via `sigstore-go`

**Status:** Accepted (`Mission 08`, `M08-006`, `M08-007`)
**Date:** `2026-12-04`
**Supersedes:** Mission 02/06 zero-external-module boundary for `internal/provenance` (`ADR-0001`, `ADR-0012`)

## Context

Through Mission 07 (`v0.7.0-rc.1`), KERNVEIL's runtime `internal/provenance` package intentionally maintained zero external Go dependencies (`go list -m all` empty of third-party modules) and returned `StatusUnsupported` for any Sigstore OIDC/Fulcio bundle lacking local keyed verification. As documented in Mission 07 limitations, implementing full X.509 Fulcio chain validation, SCT verification, Rekor SET/Merkle inclusion verification, and TUF root lifecycle from scratch in pure stdlib Go would introduce high cryptographic implementation risk.

Two options were evaluated for Mission 08 (`M08-006`):
1. **Option A — `github.com/sigstore/sigstore-go` (`v1.4.1`, `Apache-2.0`):** Upstream maintained Sigstore verification library verifying v0.1/v0.2/v0.3 protobuf bundles against an explicit `root.TrustedRoot` (`trusted_root.json`), enforcing Fulcio CA chains, Rekor transparency log verification, signed/integrated timestamps, and OIDC SAN + issuer policies (`verify.WithCertificateIdentity`).
   - *Pros:* Cross-platform (`windows`, `linux`, `darwin` without external `cosign` binary), maintained by Sigstore (`Apache-2.0`), zero CVEs under `govulncheck v1.10.0`, deterministic offline verification from explicit versioned `TrustedRoot` stores.
   - *Cons:* Ends the historical "zero external Go modules" posture (`go.mod` adds `sigstore-go` and its transitive dependencies; zero runtime ML/LLM/embeddings/cloud control-plane deps remain enforced).
2. **Option B — External `cosign` Binary Subprocess Adapter:**
   - *Pros:* Keeps `go.mod` dependency-free.
   - *Cons:* Fails whenever `cosign` is not pre-installed on Windows/macOS/Linux endpoints, expands `os/exec` subprocess surface, complicates cross-host root distribution, and couples package verification to CLI flag drift across `cosign` v2/v3.

## Decision

Adopt **Option A (`github.com/sigstore/sigstore-go@v1.4.1`)** inside `internal/provenance` alongside an explicit versioned offline trust-root lifecycle (`internal/provenance/trustroot.go`, `docs/security/provenance-root-trust-contract.md`).

## Invariants Preserved & Enforced

1. **No Self-Trusting Bundles:** Verification ALWAYS requires an operator/admin-configured `TrustedRoot` store; roots supplied inside an untrusted bundle are ignored/rejected.
2. **Default-Deny Identity & Policy Separation:** Cryptographic bundle validity (`SignedEntity`) never grants admission by itself; caller `Expected` identity constraints (`AllowedOIDCIssuers`, `AllowedCertificateSANs`/`Regex`, `AllowedSourceRepos`, `AllowedWorkflows`, `BuilderIDs`, `PredicateTypes`, exact artifact digest) are checked independently in strict policy evaluation.
3. **Explicit Distinction:** `KeyedAttestationProvider` / `SigstoreProvider` runtime third-party verification remains strictly separate from CI release signing (`cosign` / `actions/attest-build-provenance`).
4. **Honest Dependency Accounting:** `README.md`, `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, SBOMs, and `kernveil version --json` / `doctor --json` reflect `sigstore-go` accurately (while `runtime_ai_ml_deps` remains `false`).
