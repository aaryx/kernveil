# Mission 04 Authoritative Identity & Authorization Research

**Mission:** 04  
**Research Scope:** Cryptographic signing, canonical serialization, scoped capability authorization, Zero Trust architecture, durable cross-process storage, and MCP security alignment.  
**Decision Constraint:** Pure Go standard library (`CGO_ENABLED=0`, zero runtime ML/LLM, zero mandatory cloud services).

---

## 1. Cryptographic Primitives & Standards Evaluated

1. **Ed25519 / Ed25519ctx (RFC 8032, Go `crypto/ed25519`):**
   - `crypto/ed25519` in Go `1.27.4` supports `ed25519.Options{Context: ...}` with `Sign` and `VerifyWithOptions`, providing RFC 8032 `Ed25519ctx` (`dom2` domain-separation tag up to 255 bytes) directly in the standard library.
   - Deterministic signature generation (unlike ECDSA) eliminates per-signature RNG nonce catastrophe, while embedding a protocol/domain context string (e.g., `"kernveil-cap-v1:mcp_tool_call"`) prevents cross-protocol or cross-domain signature reuse even if canonical payload fields look structurally similar.
   - Selected over JWS/JWT (RFC 8725) to avoid header-based `alg: none` confusion, `jku`/`x5u` remote key fetching, and inline untrusted JWK injection attacks.

2. **Canonical Action Serialization (RFC 8785 vs Existing `identity.MarshalCanonical`):**
   - Structured JSON objects vary across key order, whitespace, and numeric notation. KERNVEIL already implements deterministic key-sorted whitespace-free canonical serialization (`internal/identity.MarshalCanonical`) with `json.UseNumber()` preservation.
   - Combining `identity.MarshalCanonical` + `json.NewDecoder.DisallowUnknownFields` + trailing-token and duplicate-key rejection + explicit fixed-prefix SHA-256 domain separation (`"kernveil-action-v1\x00"`) avoids pulling unvetted third-party JCS parsers while preserving strict non-ambiguous canonicalization for all KERNVEIL payloads.

3. **Zero Trust & Capability Models (NIST SP 800-207, Cedar, OPA, Biscuit, Macaroons):**
   - **NIST SP 800-207:** Separates Policy Engine (PE), Policy Administrator (PA), and Policy Enforcement Point (PEP), forbidding implicit ambient trust. KERNVEIL's `policy.Engine` / `supplypolicy.Engine` acts as PE, `approval.Store` + `keyring.Store` act as local PA, and `gateway`/`installer`/`runtimeexec` act as PEPs.
   - **OPA & Cedar:** Centralized declarative evaluation engines; already superseded in KERNVEIL by typed deterministic Go rule evaluation (`ADR-0004`) to eliminate policy DSL runtime dependencies.
   - **Biscuit / Macaroons:** Decentralized attenuated capability tokens (`Biscuit` uses Ed25519 + Datalog; `Macaroons` use chained HMACs). Full Datalog policy attenuation across untrusted hops exceeds Mission 04's single-supervisor local authorization scope (`ADR-0017`). Instead, KERNVEIL issues narrow, single-domain, non-wildcard, bounded-TTL signed capability tokens (`internal/capabilitytoken`) backed by a durable local consumption and revocation ledger.

4. **Durable Cross-Process Atomic Storage (`O_CREATE|O_EXCL` vs SQLite vs `bbolt`):**
   - SQLite (`WAL`) requires `-shm` mmap sidecars incompatible with WSL2 9p/DrvFs mounts (`kernveil-durable-storage`) and adds CGO or heavy pure-Go transpiled dependencies (`modernc.org/sqlite`).
   - `bbolt` uses single-writer `flock` B+tree files; however, OS-native `os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)` provides OS-atomic mutual exclusion on both POSIX (`openat(O_CREAT|O_EXCL)`) and Windows (`CreateFile(CREATE_NEW)`) for per-capability single-use consumption tombstones (`claims/<cap_id>.claim`) with zero external dependencies, paired with temp-file + `fsync` + `Close` + `Rename` for durable request/revocation documents under a file lock.

---

## 2. Explicit Research Non-Claims

- KERNVEIL does **not** claim RFC 8785 universal interoperability compliance, OAuth 2.0 / DPoP (RFC 9449) server compliance, or SPIFFE/SPIRE federation in Mission 04.
- Signed capabilities issued without a separate channel proof are explicitly classified as **signed bearer credentials bound to scope + session**, not cryptographic proof-of-possession tokens.
