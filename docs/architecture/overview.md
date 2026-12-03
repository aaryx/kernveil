# KERNVEIL Architecture Overview

Status: Mission 01 (advanced MCP mediation) on Windows AMD64. Mission 00.1 baseline preserved.

## 1. System in one paragraph

KERNVEIL sits between an autonomous agent (an MCP client) and an MCP server process. It accepts
line-delimited JSON-RPC on stdin, enforces a documented session lifecycle and capability
matrix, resolves the called tool in an immutable catalog, verifies the tool's fingerprint and
its local trust state, validates the arguments against a bounded schema subset, evaluates a
deterministic default-deny policy, writes a durable hash-chained audit record, and only then
forwards the request to the upstream process. Responses are correlated back to the exact
in-flight client request. Everything outside that path fails closed.

## 2. Component map

| Component | Package | Responsibility |
| --- | --- | --- |
| CLI | `cmd/kernveil`, `internal/cli` | Commands, exit codes, JSON output, trust administration |
| Config | `internal/config` | Strict typed JSON, bounds, conflict validation |
| Protocol | `internal/protocol` | Bounded framing, strict JSON-RPC parse, id canonicalization, state machine |
| Capability | `internal/capability` | Enforced capability matrix (direction-aware) |
| Catalog | `internal/catalog` | Immutable generations, pagination, duplicate/bounds rejection |
| Fingerprint | `internal/fingerprint` | Versioned canonicalization profile + SHA-256 |
| Trust | `internal/tooltrust` | Persistent, digest-protected trust records + state machine |
| Schema | `internal/schema` | Bounded JSON Schema subset validator |
| Policy | `internal/policy` | Deterministic evaluation, deny precedence, simulation |
| Gateway | `internal/gateway` | Mediation pipeline, authorization record, dispatch, correlation |
| Audit | `internal/audit` | Durable hash-chained journal (schema v2), verification |
| Execution | `internal/execution` | Non-shell subprocess supervision, env allowlist |
| Identity / Keyring | `internal/identity`, `internal/keyring` | Purpose-isolated `Ed25519ctx` keys (`Capability`, `Checkpoint`, `Evidence`) and cryptographic session lifecycle |
| Approval / Authz | `internal/approval`, `internal/capabilitytoken`, `internal/authorization` | Single-use capability credentials, dual-control approvals, replay tombstones, revocation ledger |
| Snapshot / Recovery | `internal/snapshot`, `internal/recovery`, `internal/safefs` | Conflict-aware `os.Root` workspace snapshots, crash-durable atomic locking, recovery plans |
| Audit / Forensics | `internal/audit`, `internal/checkpoint`, `internal/incident`, `internal/evidence` | Append-only SHA-256 JSONL v4 chains, signed checkpoints, timeline reconstruction, offline bundles |
| Network Guard | `internal/netguard` | Pure-Go SSRF & DNS-rebinding dialer guard + cross-origin redirect lockdown (`registry`, `artifact`, `vuln`) |
| Supply Chain / Staging | `internal/registry`, `internal/typosquat`, `internal/provenance`, `internal/supplychain`, `internal/installer` | Package identity, deterministic typosquatting/confusable risk signals, SLSA v1/PEP 740 verification, offline `pip`/`npm` staging & confined installation |
| Sandbox Runtime | `internal/sandbox`, `internal/runtimeexec` | `linux/amd64` 6-namespace + Landlock ABI >= 3 + `seccomp-bpf` (`io_uring` + modern mount APIs denied) + cgroups v2 aggregate limits + `CloseOnExec` FD cleanup |

## 3. Mediation pipeline (per `tools/call`)

```
framing → parse → lifecycle → capability → catalog lookup → fingerprint
       → trust state → schema validation → policy evaluation → durable audit
       → dispatch → response correlation → outcome record
```

Ordering is *operation-specific*, not universal:

- `initialize`, `ping`, notifications: lifecycle/capability only, no policy action.
- `tools/list`: requires READY; publishes a catalog generation; never authorizes a call.
- `tools/call`: the full chain above.
- Unsupported methods: refused before any upstream traffic.

## 4. Trust boundaries

1. **Agent ↔ gateway (untrusted → mediating):** input is data; ids, names, and arguments are
   validated, bounded, and never trusted for identity.
2. **Gateway ↔ configuration (local operator):** the configured `server_id`, rules, and trust
   records are the authority source. Config integrity is not yet cryptographically protected.
3. **Gateway ↔ upstream server (untrusted process):** advertised metadata is untrusted;
   fingerprints bind it, trust must be granted explicitly, and responses are correlated by id.
4. **Gateway ↔ audit file (durable evidence):** append-only hash chain; mandatory persistence
   precedes dispatch.
5. **Outside all boundaries:** direct filesystem/network actions by the agent or upstream. MCP
   mediation does not constrain them (Mission 03).

## 5. Concurrency model

- One goroutine reads client frames, one reads upstream frames; writes are serialized by a
  single writer per direction (no interleaved partial frames).
- In-flight requests are bounded by `gateway.max_in_flight_requests` (default 16) and tracked in
  a map keyed by canonical id; duplicate ids are rejected.
- Catalog snapshots are immutable and swapped atomically under a mutex; readers hold a snapshot.
- Trust store access is mutex-guarded with mtime/size-triggered reload.
- Shutdown cancels the session context, fails in-flight requests explicitly, closes pipes, and
  waits for the supervisor with a bounded grace period; `killProcessTree` is the last resort.

## 6. Data durability

| Artifact | Guarantee |
| --- | --- |
| Audit journal | `fsync` per record before dispatch; SHA-256 chain; v1 records still verify |
| Trust store | Atomic temp+rename; digest covers records; corruption → UNAVAILABLE |
| Catalog | In-memory only; rebuilt by discovery; previous generation retained on failed refresh |
| Config | Read-only at runtime |

## 7. What Mission 01 added to the architecture

- Catalog, fingerprint, trust, schema, capability packages (new boundaries, not rewrites).
- Explicit authorization record binding session, request, server, tool, fingerprint, catalog
  generation, policy identity, and decision reason.
- Audit schema v2 with discovery/trust/capability/schema evidence and a pure decoder for
  high-throughput fuzzing.
- CLI administration: `tools list|inspect|fingerprint`, `trust list|enroll|revoke`,
  `policy simulate`.
- Package-age vs version-age separation in the supply-chain gatekeeper.

## 8. Deferred by design

OS confinement (`CONFINED`), human approval backend, installer interception, provenance
verification, remote transports, external audit checkpoints. See
`docs/security/limitations.md` and `docs/verification/mission-02-handoff.md`.
