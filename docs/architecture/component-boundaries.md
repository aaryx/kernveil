# Component Boundaries

Mission 01 additions are marked **[M01]**. Boundaries are dependency directions: an arrow means
"may import".

## 1. Dependency graph (production code)

```
cmd/kernveil → internal/cli → {config, policy, audit, gateway, registry, supplychain,
                               catalog, fingerprint, schema, tooltrust, capability, identity}
internal/gateway → {config, policy, audit, protocol, catalog, fingerprint, tooltrust,
                    schema, capability, execution, identity}
internal/policy  → {config, tooltrust}
internal/catalog → {config, fingerprint, protocol, schema}
internal/tooltrust → fingerprint
internal/schema  → config (strict decoding only)
internal/fingerprint → stdlib only
internal/capability → stdlib only
```

Forbidden edges (enforced by review, verified by `go list` in this mission): no package imports
`cmd/`, no core package imports `internal/cli`, `internal/policy` never imports `internal/gateway`,
`internal/fingerprint`/`internal/capability`/`internal/schema` never import the gateway or audit.

## 2. Boundary contracts

### `internal/fingerprint` **[M01]**
- Input: an already-decoded `Definition` (server id, name, description, schema bytes, extras).
- Output: 64-hex SHA-256, or a typed error.
- Guarantee: pure function; same input bytes → same digest across processes and restarts.
- Does not: decide trust, read files, or interpret schema semantics.

### `internal/schema` **[M01]**
- Input: schema bytes (compiled once) and argument bytes (per call).
- Output: nil or `*ValidationError{Reason, Path}`.
- Guarantee: bounded work, fail-closed on unsupported keywords, no remote references.
- Does not: authorize, dispatch, or mutate arguments.

### `internal/catalog` **[M01]**
- Input: decoded `tools/list` pages, server id, protocol revision.
- Output: immutable `Snapshot` with monotonic `Generation`.
- Guarantee: all-or-nothing publish; previous snapshot retained on failure; bounded size.
- Does not: trust anything; a catalog entry is an observation, never an authorization.

### `internal/tooltrust` **[M01]**
- Input: explicit enroll/revoke calls, observed fingerprints.
- Output: `State` per (server, tool) plus a persistent digest-protected document.
- Guarantee: no silent overwrite; corruption → `UNAVAILABLE`; out-of-band revocation reloaded.
- Does not: auto-approve, evaluate policy, or write trust from the data path.

### `internal/policy`
- Input: `Action` (server, tool, operation, capability, trust state, fingerprint, args) and
  compiled rules.
- Output: `Decision{Allowed, FailedRules, Reason, Simulated}`.
- Guarantee: deterministic, default-deny, deny precedence, stable reason codes.
- Does not: execute code, read the network, or trust annotations.

### `internal/gateway` **[M01 substantially rewritten]**
- Owns: session state, capability enforcement, catalog lifecycle, trust lookup, schema gating,
  authorization record, audit-before-dispatch, dispatch, correlation, outcome recording.
- Does not: implement policy semantics or schema semantics (delegates), or persist trust.

### `internal/audit`
- Owns: record schema v1/v2, version-aware hashing, append + `fsync`, verification, pure decode.
- Does not: decide what to record (gateway does) or redact field semantics beyond configured keys.

### `internal/execution`
- Owns: subprocess start with env allowlist, stderr ring buffer, bounded graceful shutdown.
- Does not: confine the process (no namespaces, cgroups, seccomp, Landlock).

## 3. Test-only boundaries

- `tests/integration` drives a real `gateway.Gateway` over `io.Pipe` with a synthetic upstream.
- `tests/adversarial` exercises hostile inputs against individual components.
- `internal/cli` acceptance tests spawn a helper MCP server by re-executing the test binary
  (`TestHelperProcessMCP`), so no external fixture binary is required.
- No test reads `D:\Project\Skills` or the network.

## 4. Invariants that cross boundaries

1. Authority is only ever created by `internal/config` records and `internal/tooltrust` records.
2. Nothing in the request path may widen the capability matrix.
3. The gateway never dispatches without a durable audit record when `audit.mandatory` is true.
4. Fingerprint and trust comparisons happen before policy for `tools/call`, so policy can rely on
   `TrustState` and `Fingerprint` being resolved values.
