---
name: kernveil-audit-integrity
description: "Design and review cryptographic audit integrity for KERNVEIL: canonical serialization (RFC 8785 vs TLV), domain-separated hash chaining, Ed25519/HMAC signing, key custody/rotation, external checkpoints, redaction-before-hashing, and tamper-evidence limits."
metadata:
  version: "1.1.0"
  domains: "G H C"
---

# kernveil-audit-integrity

## Purpose and Scope

Provide concrete cryptographic and audit-ledger engineering guidance for canonical record encoding, hash chaining, digital signatures/MACs, key lifecycle, redaction, and independent verification — while accurately stating the fundamental limits of local tamper evidence. Cryptographic algorithm choices and storage backends are decided in Mission 00.

## Activation Triggers

Use when:
- Designing or reviewing audit event schemas, canonical serialization, hash chains, signatures, checkpoints, or independent audit verifiers.
- Auditing key generation, key storage, key rotation/revocation, or secret redaction in audit pipelines.

Do not use alone for:
- SQLite PRAGMAs, WAL/DELETE durability, or atomic file replacement mechanics (pair with `kernveil-durable-storage`).
- Diagnostic `log/slog` CLI logging (use `kernveil-cli-engineering` — diagnostics are NOT mandatory audit logs).

## Engineering Guidance

### 1. Canonical Serialization and Domain Separation
- **Ordinary `encoding/json` is NOT canonical.** Map key ordering, whitespace, numeric formatting (`1` vs `1.0` vs `1e0`), escaped Unicode, and duplicate keys cause distinct byte sequences for "equivalent" JSON objects.
- Choose one deterministic canonical encoding in Mission 00 and enforce it strictly on both write and verify:
  - **RFC 8785 (JCS)** if JSON is chosen (strict integer/float rules, UTF-16 code-unit key sorting, reject duplicate keys, reject NaN/Inf, validate UTF-8), OR
  - **Explicitly versioned, length-prefixed binary encoding** (e.g., canonical TLV/CBOR-deterministic with exact field types and zero ambiguity).
- **Mandatory record fields:** `schema_version`, monotonic `sequence` (`uint64`), UTC timestamp (recorded as data, not trusted as sole ordering proof), `session_id`, `principal`, `action`, `canonical_args_hash`, `policy_revision_hash`, `tool_schema_hash` (where applicable), `decision` (`ALLOW`/`DENY`), `reason_code`, `key_id` (if signed), and `prev_hash`.
- **Domain separation:** compute record hashes with an explicit domain separator and fixed-length/length-prefixed inputs, e.g., `SHA-256("kernveil-audit-v1\x00" || uint64_be(seq) || prev_hash || canonical_payload)` with a documented genesis `prev_hash` (e.g., 32 zero bytes + genesis domain tag) to prevent second-preimage, length-extension, and cross-protocol collision attacks.

### 2. Tamper-Evident vs Tamper-Proof (Critical Limitation!)
- **A local hash chain alone does NOT prevent total rewrite or tail truncation!** An attacker with write access to the local audit file (and local signing key, if co-located) can delete the last $k$ records (truncation) or rewrite the entire chain from genesis and recompute every hash/signature cleanly.
- **External/independent checkpoints are required to bound truncation and rewrite:**
  - Periodically anchor `(sequence, head_hash, timestamp, signature)` to an independent trust domain outside the local writable host (e.g., append-only remote log, hardware token/YubiKey/TPM monotonic counter, signed git tag/CI artifact, or operator-held checkpoint file).
  - The independent verifier MUST explicitly report **what trust anchor it verified against** (genesis-only internal consistency vs anchored checkpoint at sequence $N$) and **what attacks remain undetectable** without an external anchor. Never market a local hash chain as "tamper-proof".

### 3. Cryptographic Primitives and Key Lifecycle
- **Standard library vetted primitives only:** `crypto/sha256` (or `sha512`), `crypto/ed25519` (deterministic signatures, no nonce-reuse catastrophe unlike ECDSA!), `crypto/hmac` (symmetric MAC when verifier shares secret), `crypto/rand` for all randomness, `crypto/subtle.ConstantTimeCompare` for digest/MAC equality. Zero custom cryptography.
- **Hashing != Authentication:** SHA-256 provides integrity relative to a trusted hash anchor, NOT signer identity. Signatures (Ed25519) provide origin authentication only when the verifying public key is distributed and pinned through an independent trust channel.
- **Key custody, rotation, and revocation:**
  - Store private signing keys strictly outside agent/sandbox reach (`0600` file, OS keystore, or hardware-backed signer when configured).
  - Embed `key_id` (`kid`) in signed records/checkpoints; chain key-rotation events explicitly (`old_key` signs rotation record introducing `new_key`, or operator-pinned trust store authorizes epoch keys).
  - Document compromise/revocation procedure: records after revocation timestamp/sequence are untrusted; never silently trust a self-signed key swap from inside the untrusted log alone.

### 4. Redaction Before Hashing and Mandatory Durability Semantics
- **Minimize and redact BEFORE canonical serialization and hashing:** secrets, credentials, bearer tokens, private keys, and PII must never enter the canonical hashed bytes (otherwise verification requires keeping secrets in the audit log forever!). Hash sensitive arguments by salted/scoped digest or redact deterministically before hashing.
- **Sanitize control characters** (`\r`, `\n`, NUL, ANSI escapes) in text fields.
- **Durability relative to protected effects:** mandatory audit record commit MUST complete durably (`kernveil-durable-storage`) **before** executing the protected effect (or use explicit two-phase `INTENT` committed before effect + `OUTCOME` committed after effect so crashes mid-effect leave an explicit `INCOMPLETE/UNKNOWN` record rather than a silent gap).
- **Mandatory audit failure = fail closed:** if the audit store cannot commit (disk full, corrupt chain, missing key, I/O error), DENY new protected actions. Do NOT detach mandatory audit writes into fire-and-forget goroutines (`golang-context`).

## Security Invariants

- Mandatory audit failures block new protected actions fail-closed.
- No private keys, raw credentials, or unredacted secrets are ever written to audit records or diagnostic logs.
- Independent verification explicitly distinguishes internal chain consistency from external-checkpoint-anchored tamper evidence.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Claiming local SHA-256 hash chain prevents truncation or rewrite | Attacker with disk write deletes tail or rewrites from genesis | Require external/independent checkpoint anchor and report anchor scope honestly |
| Hashing output of Go `json.Marshal` without canonical rules | Key/float/whitespace variations break cross-version verification | Specify RFC 8785 JCS or deterministic length-prefixed binary with golden vectors |
| Signing with private key stored in same writable dir as agent | Compromised process forges arbitrary valid signatures | Isolate signing key outside sandbox/agent reach; support external checkpoints |
| Logging mandatory audit in `go writeAudit(context.WithoutCancel(ctx))` | Returns "allowed/succeeded" before audit is durable; silently loses audit on crash/error | Commit mandatory audit synchronously before protected effect |
| Redacting secrets only when displaying audit logs | Raw secrets remain embedded permanently in hashed audit storage | Redact/minimize strictly *before* canonicalization and hashing |
| Comparing digests with `==` at auth/MAC boundaries | Timing side-channel on MAC verification | Use `hmac.Equal` / `crypto/subtle.ConstantTimeCompare` |

## Required Verification Procedures

1. Golden canonical-encoding test vectors (cross-checked byte-for-byte against independent encoder).
2. Negative integrity tests: 1-bit payload flip, modified previous hash, deleted middle record, reordered records, tail truncation (showing detection WITH external checkpoint and honest limit WITHOUT checkpoint), duplicate sequence numbers, unknown `key_id`, forged signature.
3. Concurrency & durability tests: concurrent writers serialized cleanly under `-race`, disk-full (`ENOSPC`) blocks new protected actions fail-closed, crash mid-effect produces explicit incomplete-outcome state.
4. Secret-canary tests verifying canary credentials never appear in persisted audit bytes.

## Explicit Limitations

- Does not select exact storage backend, signing algorithm (Ed25519 vs HMAC vs hardware signer), or external checkpoint transport prior to Mission 00.
- Local cryptographic audit detects post-facto modification relative to a trusted anchor; it does not prevent host-root deletion of local storage.

## Authoritative References

- [RFC 8785: JSON Canonicalization Scheme (JCS)](https://www.rfc-editor.org/rfc/rfc8785)
- [pkg.go.dev/crypto](https://pkg.go.dev/crypto)
- [pkg.go.dev/crypto/ed25519](https://pkg.go.dev/crypto/ed25519)
- [pkg.go.dev/crypto/rand](https://pkg.go.dev/crypto/rand)
- [pkg.go.dev/crypto/subtle](https://pkg.go.dev/crypto/subtle)
- [SQLite Atomic Commit](https://sqlite.org/atomiccommit.html)

## Acceptance Criteria

- Canonical byte format, domain separation, chain linkage, key-ID/rotation model, and pre-hash redaction are fully specified and vector-tested.
- Verifier detects bit flips, reordering, deletion, and checkpoint-bounded truncation, and explicitly states its trust anchor and limitations.
- Mandatory audit failure is proven to fail closed before executing new protected effects.
