# ADR-0017: Cryptographic Identity, Scoped Capabilities, and Durable Human Approval Architecture

**Date:** 2026-12-03  
**Status:** Accepted (`0.4.0-mission04`)  
**Supersedes / Extends:** Mission 01 placeholder (`APPROVAL_UNSUPPORTED_FAIL_CLOSED`), ADR-0001, ADR-0004, ADR-0006, ADR-0016

---

## Context

Prior to Mission 04, `REQUIRE_APPROVAL` policy rules failed closed unconditionally (`APPROVAL_UNSUPPORTED_FAIL_CLOSED`), execution sessions were unauthenticated identifiers, and installer confirmation (`--confirm`) carried no cryptographic signature binding exact actions across restarts or concurrent processes.

## Decision

1. **Fixed Cryptographic Profile (`internal/keyring`, `internal/capabilitytoken`):**
   - Use pure Go standard library `crypto/ed25519` with RFC 8032 context separation (`Ed25519ctx` via `ed25519.Options{Context: ...}`), `crypto/sha256` with explicit domain prefixes (`kernveil-action-v1\x00`), `crypto/rand` for unpredictable IDs (`kvid-...`, `kvc-...`, `kva-...`, `kvs-...`), and `crypto/subtle.ConstantTimeCompare` for digest verification.
   - Zero custom cryptography, zero inline JWK/self-signed verification keys in tokens, zero wildcard `allow-all` default tokens, and fixed algorithm string `"Ed25519ctx"`.

2. **Package Boundaries (No Conflicting Concepts):**
   - `internal/keyring`: local trusted identity & Ed25519 key lifecycle (`ACTIVE` / `ROTATED` / `REVOKED`), storing private seeds strictly in `keys/<kid>.key.json` (`0600`) separate from public `keyring.json`.
   - `internal/identity`: canonical JSON (`MarshalCanonical`), tool identity/fingerprinting, and durable `SessionIdentity` lifecycle (`CREATED`, `ACTIVE`, `EXPIRED`, `REVOKED`, `TERMINATED`, `INVALID`).
   - `internal/capabilitytoken`: versioned scoped capability format & canonical `ActionSpec`/`ActionDigest` computation (distinct from `internal/capability`, which remains the MCP protocol capability firewall).
   - `internal/approval`: bounded request store (`PENDING`..`OUTCOME_UNKNOWN`), durable revocations ledger, monotonic clock rollback floor, and OS-atomic `O_CREATE|O_EXCL` single-use claim tombstones.
   - `internal/authorization`: shared service orchestrating session, policy, capability, approval consumption, and pre-dispatch audit checks across `gateway`, `installer`, `runtimeexec`, and `cli`.

3. **Zero New Third-Party Dependencies for Concurrency/Storage:**
   - Reject external SQLite/CGO or `bbolt` dependencies for Mission 04. Use OS-atomic `os.OpenFile(..., O_CREATE|O_EXCL|O_WRONLY, 0o600)` claim tombstones plus lockfile-serialized atomic temp-write + `fsync` + `Close` + `Rename` updates, compatible with pure-Go builds (`CGO_ENABLED=0`) on Linux, WSL2, macOS, and Windows.

## Consequences & Tradeoffs

- **Positive:** Preserves `go list -m all` with zero external runtime dependencies; cross-process single-use consumption works natively without CGO; `Ed25519ctx` enforces mathematical domain segregation across MCP, installer, confined execution, and admin approval domains.
- **Negative / Limits:** Capabilities without channel-bound proofs remain bearer credentials if leaked outside the boundary; same-user host processes outside Linux `CONFINED` sandboxes are not hardware-isolated from key files; distributed multi-host key synchronization and hardware HSM/TPM backing remain outside Mission 04 scope.
