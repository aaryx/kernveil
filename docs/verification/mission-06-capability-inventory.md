# KERNVEIL Capability Inventory & Security Surface Map (Mission 06)

**Mission:** 06 — Comprehensive Security Assurance, Capability Closure, Adversarial Validation & RC Qualification  
**Go Toolchain:** `go version go1.27.4 windows/amd64`  
**External Module Dependencies:** `0` (`go.mod` contains stdlib + `github.com/kernveil/kernveil` only)  
**Total Go Packages:** `40` (`1` CLI binary `cmd/kernveil`, `37` `internal/*` packages, `2` `tests/*` suites)

---

## 1. CLI Surface Inventory (`internal/cli`)

All commands fail closed on invalid arguments, missing mandatory config, or unsupported confinement environments, separating structured JSON/human output on `stdout` from diagnostics on `stderr`.

| Command | Subcommands / Modes | Enforcement Domain |
|---|---|---|
| `version` | `--json` | Build, platform, mode availability, Landlock ABI, `runtime_ai_ml_deps: false` |
| `doctor` | `--config`, `--json` | Host kernel confinement readiness & optional config validation |
| `init` | `--output`, `--force` | Generates default-deny `kernveil.json` (`GATEWAY`) |
| `proxy` | `--config`, `--profile`, `--state-dir`, `--identity-dir`, `--approval-dir`, `--session-id`, `--principal` | MCP JSON-RPC 2.0 stdio gateway (`GATEWAY`, `MONITOR`, optional `CONFINED` upstream) |
| `run` | `--profile`, `--audit`, `--state-dir`, `--identity-dir`, `--approval-dir`, `--timeout` | Direct Linux `CONFINED` workload execution via supervisor handshake |
| `identity` | `init`, `inspect`, `rotate`, `revoke`, `register-key` | Ed25519ctx domain-separated key management (`kvk1-`) |
| `capability` | `inspect`, `verify`, `revoke` | Signed capability token inspection, signature/digest verification, revocation |
| `approval` | `list`, `inspect`, `approve`, `deny`, `revoke` | Human-in-the-loop single-use approval queue + revocation ledger |
| `sandbox` | `doctor`, `validate`, `explain`, `init` | Kernel capability probing, strict profile decode, control explanation, strict-offline profile generation |
| `session` | `list`, `inspect`, `create`, `stop`, `revoke` | Sandbox process session tracking & cryptographic session lifecycle |
| `policy` | `validate`, `explain`, `simulate` | Default-deny policy validation & non-executing simulation |
| `package` | `check`, `inspect`, `verify`, `explain` | PyPI/npm metadata gatekeeper, dependency/age/artifact/OSV checks |
| `dependency` | `scan`, `graph` | Bounded lockfile/requirements parsing (`package-lock.json`, `requirements.txt --hash`) |
| `artifact` | `verify`, `store` | Streaming SHA-256/SHA-512/SRI verification & `0600` content-addressed store |
| `provenance` | `verify` | Fail-closed Ed25519 DSSE / in-toto provenance verification |
| `install` | `plan`, `verify`, `apply` (`--confirm`, `--dry-run`, `--profile`) | Digest-bound immutable plan & mediated non-shell installer (`npm ci`, `pip install --require-hashes`) |
| `sbom` | `export` | Deterministic CycloneDX 1.5 resolved-inventory export |
| `cache` | `status`, `verify` | Bounded metadata cache accounting & integrity check |
| `tools` | `list`, `inspect`, `fingerprint` | Read-only MCP tool catalog & deterministic schema fingerprinting |
| `trust` | `list`, `enroll`, `revoke` | Explicit tool fingerprint trust store (`GATEWAY` trust gating) |
| `audit` | `list`, `verify`, `search`, `rotate`, `checkpoint` | Domain-separated SHA-256 JSONL audit chain, archive rotation & signed checkpoints |
| `incident` | `inspect`, `timeline` | Correlated timeline reconstruction across audit, approvals, snapshots & recovery |
| `evidence` | `export`, `inspect`, `verify` | Offline-verifiable signed forensic bundles |
| `snapshot` | `capture`, `inspect`, `verify`, `diff` | `os.Root`-contained content-addressed workspace snapshots |
| `recovery` | `plan`, `preview`, `approve`, `apply`, `verify` | Conflict-checked, approval-bound filesystem recovery (`OUTCOME_UNKNOWN` fail-closed on uncertainty) |

---

## 2. Package Architecture & Security Classification

| Package | Classification | Primary Responsibility |
|---|---|---|
| `internal/config` | Security-Critical | Strict schema, mode, size/depth bounds, unknown-field rejection |
| `internal/protocol` | Security-Critical | Bounded stdio NDJSON framing, JSON depth cap, `null`-ID error rule |
| `internal/capability` | Security-Critical | MCP protocol capability firewall & supported method matrix |
| `internal/gateway` | Security-Critical | Fail-closed MCP proxy, timeout/cancel, drift/trust/approval mediation |
| `internal/policy` | Security-Critical | Default-deny deterministic policy evaluator, arg/path/substring rules |
| `internal/catalog` | Security-Critical | Immutable-generation bounded tool catalog & duplicate-name rejection |
| `internal/fingerprint` | Security-Critical | Canonical tool definition SHA-256 fingerprinting |
| `internal/tooltrust` | Security-Critical | Persistent tool fingerprint enrollment/revocation/change state machine |
| `internal/schema` | Security-Critical | Bounded fail-closed JSON Schema subset argument validator |
| `internal/execution` | Security-Critical | Non-shell subprocess runner & blocked loader env stripping |
| `internal/sandbox` | Security-Critical | Linux user/pid/mnt/net/ipc/uts NS, Landlock ABI 1+, seccomp, `no_new_privs`, rlimits, HostContext |
| `internal/runtimeexec` | Security-Critical | Single unified subprocess abstraction (`UNCONFINED` vs mandatory `CONFINED`) |
| `internal/keyring` | Security-Critical | Domain-separated Ed25519ctx key custody, rotation, revocation |
| `internal/identity` | Security-Critical | Tool identity & signed cryptographic session identity store |
| `internal/capabilitytoken` | Security-Critical | Action-digest-bound short-lived Ed25519ctx tokens |
| `internal/approval` | Security-Critical | Flood-capped pending approvals, clock-rollback guard, `O_EXCL` single-use claim |
| `internal/authorization` | Security-Critical | Unified cryptographic session + approval + token enforcement service |
| `internal/pkgid` | Security-Critical | Strict PEP 503 PyPI / npm package & exact version parsing |
| `internal/depgraph` | Security-Critical | Bounded dependency graph extraction (`ClosureEstablished`, `PinnedSet`) |
| `internal/registry` | Security-Critical | HTTPS PyPI/npm metadata fetchers, TLS >= 1.2, cross-origin redirect block |
| `internal/artifact` | Security-Critical | Streaming SHA-512/SHA-256/SHA-1 strongest-wins verification & store |
| `internal/provenance` | Security-Critical | Fail-closed DSSE / in-toto attestation verifier |
| `internal/vuln` | Security-Critical | Fail-closed OSV query provider |
| `internal/supplypolicy` | Security-Critical | Default-deny supply-chain rule & policy compiler/evaluator |
| `internal/supplychain` | Security-Critical | Coordinated non-installing package & dependency gatekeeper |
| `internal/installplan` | Security-Critical | Digest-bound, expiry-checked installation plans |
| `internal/installer` | Security-Critical | Mediated non-shell `pip`/`npm` execution (`--confirm`, plan digest, optional `CONFINED`) |
| `internal/cache` | Supporting | Integrity-checked metadata cache with eviction bounds |
| `internal/sbom` | Supporting | Resolved-inventory CycloneDX 1.5 JSON exporter |
| `internal/safefs` | Security-Critical | `WriteAtomicReplace`, `WriteExclusiveFile`, cross-process file lock, strict JSON decode |
| `internal/audit` | Security-Critical | Hash-chained JSONL writer/verifier, recursive secret redaction, segment rotation |
| `internal/checkpoint` | Security-Critical | Signed Ed25519ctx audit head checkpoints |
| `internal/evidence` | Security-Critical | Signed offline-verifiable forensic evidence archives |
| `internal/incident` | Supporting | Bounded multi-source timeline & audit correlation |
| `internal/snapshot` | Security-Critical | `os.OpenRoot`-contained SHA-256 workspace snapshotting |
| `internal/recovery` | Security-Critical | Conflict-aware, approval-bound bounded file recovery |
| `internal/cli` | Security-Critical | Exit code discipline, strict config loading, HostContext store wiring |
