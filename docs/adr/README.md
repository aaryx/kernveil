# ADR Index — KERNVEIL Architectural Decisions

| ADR | Topic | Decision |
|---|---|---|
| [ADR-0001](ADR-0001-go-baseline-and-zero-deps.md) | Go Version, Module Structure & Zero External Dependencies | Go `1.24.0` baseline, modular monolith (`cmd/` + `internal/`), zero external runtime dependencies |
| [ADR-0002](ADR-0002-cli-and-config-format.md) | CLI Framework & Strict JSON Configuration | Stdlib `flag` subcommand router + strict `schema_version: 1` JSON config (no Cobra/Viper/YAML parser) |
| [ADR-0003](ADR-0003-mcp-mediation-and-protocol.md) | MCP Protocol Implementation & Transparent Mediation | Scoped pure-Go JSON-RPC 2.0 / MCP stdio mediator (`2026-07-28` / `2025-11-25` / `2025-06-18` / `2025-03-26`) over `go-sdk` |
| [ADR-0004](ADR-0004-policy-representation-and-semantics.md) | Typed Go Policy Engine & Deterministic Semantics | Typed declarative Go policy rules with default-deny and deny-overrides-allow over CEL/OPA |
| [ADR-0005](ADR-0005-concurrency-and-session-lifecycle.md) | Concurrency Model & Session Lifecycle | Bounded worker/in-flight semaphores, per-side correlation maps, context-owned shutdown & process reaping |
| [ADR-0006](ADR-0006-audit-persistence-and-integrity.md) | Durable Append-Only Hash-Chained Audit Store | Synchronous `fsync` hash-chained JSONL journal over SQLite (zero CGO, explicit checkpoint limits) |
| [ADR-0007](ADR-0007-supply-chain-registry-and-platform-boundaries.md) | Package Registry Interfaces, Platform Boundaries & Testing | Pure interfaces with injected clock/HTTP client, OS build-tagged supervision, table+fuzz+adversarial testing |

## Mission 01

| ADR | Topic | Decision |
| --- | --- | --- |
| [ADR-0008](ADR-0008-tool-catalog-and-fingerprint-profile.md) | Immutable Tool Catalog & Fingerprint Profile | All-or-nothing generationed snapshots; versioned `kernveil-tool-fingerprint-v1` SHA-256 profile (deliberately not RFC 8785) |
| [ADR-0009](ADR-0009-tool-trust-store-and-state-machine.md) | Explicit, Persistent, Digest-Protected Tool Trust | Human enrollment only; exact fingerprint+profile match; atomic digest-protected document; corruption ⇒ UNAVAILABLE |
| [ADR-0010](ADR-0010-bounded-json-schema-subset.md) | Argument Validation Strategy | Documented JSON Schema subset that refuses unsupported keywords instead of ignoring them; no new dependency |
| [ADR-0016](ADR-0016-unified-runtimeexec-and-confined-mcp.md) | Unified Execution Runtime & Confined MCP/Installer | Shared `internal/runtimeexec` layer, streaming `sandbox.StartConfined`, `HostContext` validation, shared audit journal, and `--profile` for `proxy`/`tools`/`install apply` |
| [ADR-0017](ADR-0017-cryptographic-identity-capability-and-approval.md) | Cryptographic Identity, Scoped Capabilities & Approvals | Pure-Go `Ed25519ctx` keyring (`internal/keyring`), domain-bound capabilities (`internal/capabilitytoken`), durable single-use `O_CREATE\|O_EXCL` approvals (`internal/approval`), and shared `internal/authorization` |
| [ADR-0018](ADR-0018-signed-audit-checkpoints-and-evidence.md) | Signed Audit Checkpoints, Key Purpose Separation & Evidence Bundles | Explicit `purpose` separation on Ed25519ctx checkpoint keys, exclusive OS writer lock on `audit.jsonl`, Schema v4 correlation, incident timelines & offline verifiable evidence bundles |
| [ADR-0019](ADR-0019-content-addressed-snapshots-and-recovery.md) | Content-Addressed Workspace Snapshots & Conflict-Aware Recovery | `os.Root` traversal-safe SHA-256 snapshots (`internal/snapshot`), immutable `RecoveryPlan`, `DomainRecovery` single-use approvals, durable operation journal & post-recovery digest verification |
| [ADR-0020](ADR-0020-streamable-http-feasibility.md) | Streamable HTTP MCP Feasibility Analysis | Scoped transport architecture assessment for remote Streamable HTTP MCP servers beyond stdio |
| [ADR-0021](ADR-0021-module-identity-alignment.md) | Go Module Identity Alignment (`github.com/aaryx/kernveil`) | Aligned `go.mod`, imports, SBOMs, and release provenance to `https://github.com/aaryx/kernveil` while preserving cryptographic domain separation |
| [ADR-0022](ADR-0022-release-build-architecture.md) | Pure-Go Deterministic Release Build & Verification Pipeline | Zero-dependency stdlib cross-platform build/archive generator (`internal/release`), `SOURCE_DATE_EPOCH` determinism, `SHA256SUMS` verification, and least-privilege CI signing/attestation |
| [ADR-0023](ADR-0023-rooted-sigstore-verification.md) | Rooted Runtime Sigstore Verification via `sigstore-go` | Maintained `github.com/sigstore/sigstore-go` X.509/Fulcio/Rekor verification + explicit versioned `TrustedRoot` store (`M08-006`/`M08-007`), replacing runtime `0`-external-dep claim while preserving `0` ML/LLM deps |
| [ADR-0024](ADR-0024-streamable-http-deferral-and-m08-contract.md) | Streamable HTTP Deferral & Mission 08 Contract | Retains stdio-only MCP mediation for `v0.8.0-rc.1`, deferring Streamable HTTP transport to `v0.9.0+` pending strict loopback/Origin/session-binding/SSRF gates |
