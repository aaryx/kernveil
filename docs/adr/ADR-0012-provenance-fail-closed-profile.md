# ADR-0012 — Fail-Closed Provenance Provider with a Narrow Local Profile

- Status: Accepted (Mission 02)
- Date: 2026-12-01

## Context

PyPI and npm can expose attestations, but verifying Sigstore bundles requires Fulcio identity rules,
Rekor inclusion proofs, TUF roots and a maintained client. Implementing a partial clone would invite
false conformance claims and add a large dependency/trust surface to a zero-dependency product.

## Decision

1. Define a `provenance.Provider` interface whose default implementation,
   `UnsupportedProvider`, never verifies and reports `PROVENANCE_VERIFIER_UNSUPPORTED`.
2. Policies with `require_provenance` deny unless a provider returns `StatusVerified`.
3. Implement one narrow profile, `KeyedAttestationProvider`: DSSE-style envelope, in-toto Statement
   v1, Ed25519 signature by an explicitly configured trusted key, optional predicate-type/builder
   restrictions, and mandatory subject-digest match against the verified artifact.
4. Do not implement Sigstore, Rekor, Fulcio, transparency logs or TUF, and state this in every
   contract, guarantee and report.

## Consequences

- Provenance requirements fail closed today, which is honest but limits usability.
- The keyed profile is independently testable and useful for private build systems that can sign.
- Mission 03 can add a maintained Sigstore verifier behind the same interface without changing
  policy or plan semantics.
- Key custody and rotation remain the operator's responsibility.
