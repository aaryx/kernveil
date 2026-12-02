# ADR-0009: Explicit, Persistent, Digest-Protected Tool Trust

Status: Accepted (Mission 01)

## Context

Mission 00 had no trust concept: policy rules were static `(server, tool, operation, args)`
matchers, and a freshly discovered tool could be authorized by a wildcard rule immediately. That
conflicts with zero-trust: discovery must not confer authority, and a human decision to trust an
exact tool definition must survive restarts while remaining revocable.

## Decision

1. **New `internal/tooltrust` package** with states `UNKNOWN`, `DISCOVERED`, `TRUSTED`, `CHANGED`,
   `REVOKED`, `UNAVAILABLE`.
2. **Only explicit enrollment creates `TRUSTED`**, with `(server_id, tool_name, fingerprint,
   profile_version, policy_version, created_at, provenance)` persisted.
3. **Exact match required**: same fingerprint *and* same profile version. Any mismatch →
   `CHANGED`, which cannot satisfy `require_trust`.
4. **No silent overwrite**: re-enrolling a different fingerprint over a `TRUSTED` record requires
   `--replace`; `REVOKED` records need `--replace` too.
5. **Digest-protected, atomically written document**: temp file → `fsync` → rename; digest covers
   schema version + records. Corruption or schema-version drift → `UNAVAILABLE`, which denies all
   trust-dependent calls.
6. **Reload on mtime/size change**, so out-of-band revocation applies to a running gateway without
   restart. A file that previously existed but is now missing is an error, not an empty store.
7. **Data path is read-only** for trust. Only the CLI mutates it; no MCP-reachable command exists.

Alternatives rejected:

- *Trust-by-first-use (TOFU)*: silently trusts attacker-controlled metadata; violates the mission's
  explicit-enrollment requirement.
- *SQLite for trust records*: adds CGO or a pure-Go driver dependency for a small document; Mission
  01 retains zero external runtime dependencies.
- *Trust stored in configuration*: mixes authority with policy and makes per-tool revocation
  require config rewrites and restarts.

## Consequences

- Newly discovered tools require an operator action before `require_trust` rules can pass. This is
  intentional friction.
- Operators must re-enroll after any material metadata change or profile bump (fail closed).
- The trust file is unsigned; a same-user attacker can rewrite it and recompute the digest.
  Integrity of configuration/trust files is Mission 02/05 scope.
- Concurrent administrators can lose an update (last rename wins). Documented.

## Evidence

`docs/verification/tool-trust-persistence.md`, `TestStateMachine_*`, `TestEnroll_*`,
`TestReload_*`, `FuzzTrustRecordDecoding`, mutations M05/M06,
`TestMission01_TrustGatingAndRevocationBlockDispatch`.
