# Provenance Evidence

Package: `internal/provenance`. Command: `go test -count=1 ./internal/provenance` → **PASS**, 84.2%
package-local coverage.

## Tests executed

| Test | Property established |
| --- | --- |
| `TestKeyedAttestationVerifiesTrustedSubjectBoundStatement` | Ed25519 DSSE envelope over in-toto statement verifies only when subject digest matches |
| `TestKeyedAttestationRejectsEveryFailureMode` | absent, malformed, bad base64, invalid signature, untrusted key, subject mismatch, predicate/builder policy mismatch |
| `TestUnsupportedProviderNeverVerifies` | production default always `PROVENANCE_VERIFIER_UNSUPPORTED` |
| `TestParseTrustedKeyHex` | key parsing rejects malformed/short keys |

Fuzz `FuzzVerifyEnvelope`: 123,017 executions, 0 crashes; every input returns a classified result,
never an unexpected panic.

## Policy interaction

`supplypolicy` requires `StatusVerified && Verified` when `require_provenance` is true. Any other
status denies (`PROVENANCE_REQUIRED`), except subject mismatch which is
`ARTIFACT_DIGEST_MISMATCH`. Mutation M02-04 (skipping the requirement) was detected.

## Honest status

- Real PyPI/npm attestation verification (Sigstore bundles, Fulcio identities, Rekor inclusion) is
  **NOT IMPLEMENTED**. The default provider is explicitly unsupported and fails closed.
- No live registry attestation was fetched or claimed verified.
- The keyed profile is local-only, with operator-supplied trust roots; no transparency log.
