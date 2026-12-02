# Provenance Verification Contract

Implementation: `internal/provenance` (tests `provenance_test.go`, `FuzzVerifyEnvelope`).

## 1. Two providers, one fail-closed interface

```
type Provider interface {
    Verify(ctx, envelope []byte, expected Expected) (Result, error)
}
```

**`UnsupportedProvider`** is the production default. It returns `PROVENANCE_VERIFIER_UNSUPPORTED`
and never verifies. Any policy with `require_provenance: true` therefore denies. This is deliberate:
KERNVEIL does not claim that an exposed registry attestation is verified.

**`KeyedAttestationProvider`** is a narrow, fully local profile:

- Envelope JSON: `{payloadType, payload (base64), signatures:[{keyid, sig (base64)}]}` where
  `payloadType` is `application/vnd.in-toto+json` and `payload` is an in-toto Statement v1.
- Statement: `_type: https://in-toto.io/Statement/v1`, `subject[]` with `name` and `digest`,
  `predicateType`, `predicate` (builder identity read from `predicate.builder.id` or
  `predicate.runDetails.builder.id`).
- Trust roots: an explicit map `keyid -> ed25519.PublicKey`, configured locally. No key discovery,
  no Fulcio, no Rekor, no transparency log.
- Verification requires: supported payload type, strict JSON, known key id, valid Ed25519 signature
  over the exact payload bytes, non-empty subject, and **subject digest equal to the artifact digest
  KERNVEIL verified**. Optional policy inputs restrict accepted predicate types and builder IDs.
- A valid signature over a statement whose subject digest is different is
  `PROVENANCE_SUBJECT_MISMATCH`, never success.

## 2. Statuses

| Status | Meaning |
| --- | --- |
| `PROVENANCE_ABSENT` | No envelope supplied |
| `PROVENANCE_VERIFIER_UNSUPPORTED` | No verifier configured (production default) |
| `PROVENANCE_PRESENT_UNVERIFIED` | Envelope exists but was not verified under this profile |
| `PROVENANCE_MALFORMED` | Invalid JSON/base64/statement shape |
| `PROVENANCE_INVALID_SIGNATURE` | Signature does not verify |
| `PROVENANCE_UNTRUSTED_SIGNER` | Key id not in the configured trust roots |
| `PROVENANCE_SUBJECT_MISMATCH` | Signed subject digest ≠ verified artifact digest |
| `PROVENANCE_POLICY_MISMATCH` | Predicate type or builder not allowed by policy |
| `PROVENANCE_VERIFIED_TRUSTED_SIGNER` | All checks passed |

`Result.Verified` is true only for the last status. The policy maps anything else to
`PROVENANCE_REQUIRED` (or `ARTIFACT_DIGEST_MISMATCH` for a subject mismatch).

## 3. Trust-root and key handling

Keys are supplied by the operator as `id=hex` on the CLI or programmatically. Private keys never
enter KERNVEIL. Key rotation is a configuration change; old statements fail once their key is
removed. A compromised trusted key can sign arbitrary statements — provenance is only as strong as
key custody.

## 4. Non-claims

- Not Sigstore, not SLSA-certified, no transparency log, no Rekor inclusion proof, no Fulcio
  identity binding, no TUF.
- Signature validity does not mean the code is benign; it means this key signed this statement
  about this digest.
- Registry attestation presence is recorded (`AttestationPresent`) but is not verification.
