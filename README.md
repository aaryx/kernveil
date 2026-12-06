# KERNVEIL

**Trust Nothing. Enforce Everything.**

[![Status: Experimental Pre-Release](https://img.shields.io/badge/status-experimental%20%2F%20pre--release-amber.svg)](CHANGELOG.md)
[![Go: 1.27.4](https://img.shields.io/badge/Go-1.27.4-00ADD8.svg)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-linux%2Famd64%20(confined)%20%7C%20windows%20%7C%20macos%20(portable)-slate.svg)](docs/verification/platform-compatibility.md)

KERNVEIL is a deterministic, zero-runtime-AI security runtime and mediation platform for autonomous AI coding agents (`0` ML/LLM/vector-DB modules; includes `sigstore-go` purely for rooted provenance verification per [ADR-0023](docs/adr/ADR-0023-rooted-sigstore-verification.md)).

> **Development Status (`v0.8.0-rc.2` Pre-Release + Mission 09 Hardening):** Experimental pre-release security infrastructure (`github.com/aaryx/kernveil`). KERNVEIL has **not** undergone an independent third-party security audit (see [docs/security/external-review/README.md](docs/security/external-review/README.md)); use `linux/amd64` with `CONFINED` mode whenever process isolation is required, and verify all downloaded release binaries against `SHA256SUMS`, Cosign OIDC bundles, and GitHub SLSA Build Provenance per [docs/user-guides/verify-release.md](docs/user-guides/verify-release.md). See [SECURITY.md](SECURITY.md) and [docs/security/runtime-limitations.md](docs/security/runtime-limitations.md).

## Installation & Quick Start

- **Linux / macOS / Windows Verified Installers:** See [docs/user-guides/installation.md](docs/user-guides/installation.md) (`scripts/install/install.sh`, `scripts/install/install.ps1` — Cosign/GitHub Build Provenance verification enforced by default).
- **Source Toolchain Install (`Go 1.27+`, verified on `go1.27.4`):** `go install github.com/aaryx/kernveil/cmd/kernveil@latest` (or pin a verified release tag)
- **5-Minute Quick Start & Organizational Pilot:** [examples/demo/](examples/demo/README.md), [examples/pilot/](examples/pilot/README.md), [docs/user-guides/quick-start.md](docs/user-guides/quick-start.md), [docs/user-guides/mcp-clients.md](docs/user-guides/mcp-clients.md), & [docs/user-guides/pilot-guide.md](docs/user-guides/pilot-guide.md)

---

## Problem Statement

Autonomous coding agents interact with local filesystems, package managers, and Model Context Protocol (MCP) tools while processing untrusted repository and web content:

- **Untrusted MCP servers & mutable tool metadata ("rug pulls"):** Upstream tool descriptions, hints (`readOnlyHint`), and schemas can change between discovery and invocation.
- **Excessive & ambient permissions:** Local stdio MCP servers and developer CLIs commonly inherit full user environment variables, credentials, filesystem access, and unconstrained network egress.
- **Dependency confusion & hallucinated packages ("slopsquatting"):** Misspelled or newly registered PyPI/npm packages and private-registry fallbacks create supply-chain compromise paths.
- **Unverifiable execution history:** Standard stderr logs cannot prove that policy authorization occurred durably *before* a tool or installer executed.

KERNVEIL places deterministic validation, explicit human tool trust, supply-chain checks, hash-chained audit commits, and (on supported Linux hosts) kernel-backed confinement in the execution path.

---

## Core Capabilities

### Implemented & Hardened (`Mission 08.1` Release-Qualification Closure)

- **Mandatory Plan-Policy & PEP 740 Provenance Enforcement (`D-081-01`, `D-081-02`, `internal/supplypolicy`, `internal/installer`, `internal/provenance`):** `EvaluatePlanMeta` now fails closed in both `installer.Mediator` and `kernveil install apply` whenever `require_provenance`, `require_artifact_digest`, `require_complete_closure`, `deny` lists, or `require_provider` vulnerability gates fail; removed the insecure PEP 740 unsigned outer-repository fallback.
- **Ed25519ctx-Authenticated `TrustRootStore` Updates & Atomic Revocation (`D-081-03`, `internal/provenance/trustroot.go`):** Stores initialized with an updater public key (`InitRootWithUpdater` / `--updater-pub`) require valid `Ed25519ctx` signatures for every `UpdateRootSigned` transition; `RevokeRoot` commits atomically to disk before mutating in-memory state.
- **Fail-Closed SSRF Zone-Literal Rejection & IANA 2024–2026 IPv6 Prefixes (`D-081-09`, `internal/netguard`):** Added `SafeDialContextWithResolver` + pre-DNS zone-qualified IPv6 literal refusal and blocked RFC 9637 (`3fff::/20`), RFC 9602 (`5f00::/16`), RFC 4843, RFC 7343, and `2001::/23`.
- **Mandatory Recovery Pre-Dispatch Audit & Store Isolation (`D-081-05`, `D-081-07`, `D-081-08`, `internal/recovery`, `internal/snapshot`, `internal/sandbox`):** `DomainRecovery` fails closed into `OUTCOME_UNKNOWN` before mutating files if the `RECOVERY_APPROVED` audit commit fails; snapshots exclude `.kernveil-trustroots` and `.kernveil-*` metadata directories automatically; `ConfinedProcess.WaitDone()`/`Shutdown()` broadcast-wait race closed (`D-081-06`).
- **Installer Script & CLI Exit Parity Hardening (`D-081-04`, `D-081-10`, `scripts/install/`, `internal/cli/supply.go`):** Enforced strict semver tag/URL/tar validation and `v0.8.0-rc.1` baseline alignment in `install.sh`/`install.ps1`; mapped `APPROVAL_*` install denials deterministically to `ExitPolicyDenied` (`4`).

### Previously Implemented (`0.6.0-mission06`..`v0.8.0-rc.1`)

- **SSRF & DNS-Rebinding Guard (`internal/netguard`):** Pure-Go dial-time IP validation (`SafeDialContext`) and TLS 1.2 + cross-origin redirect lockdown protecting outbound registry (`internal/registry`), artifact (`internal/artifact`), and OSV vulnerability (`internal/vuln`) HTTP transports against loopback, RFC1918, `169.254.0.0/16` metadata, CGNAT `100.64.0.0/10`, and multicast endpoints.
- **Deterministic Typosquatting & SLSA v1 / PEP 740 Provenance (`internal/typosquat`, `internal/provenance`, `internal/supplypolicy`):** Zero-ML/LLM Damerau-Levenshtein, delimiter, scoped-shadow, visual-confusable, and combosquat risk scoring integrated monotonically with `supplypolicy`; PEP 740 & SLSA v1.x bundle unwrapping failing closed (`StatusUnsupported`) on unrooted Sigstore bundles while detecting subject digest tampering.
- **Offline Installer Cache Staging & Real `pip`/`npm` Verification (`internal/installer/staging.go`):** Hash-verified `StagePipWheelhouse` and `StageNPMOfflineCache` (`_cacache/content-v2/sha512` + `index-v5`), strict `--offline` / `--no-index` flags, pre-spawn `os.Lstat` symlink-swap refusal, and end-to-end offline execution verified against real `pip 26.2.1` (`--require-hashes`) and `npm 11.11.0` (`--ignore-scripts`).
- **Linux Confinement Hardening & Cgroups v2 Budgets (`internal/sandbox`):** Added ephemeral `kernveil-<sessionID>` cgroups v2 aggregate enforcement (`memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`, `cgroup.kill`) with fail-closed `SANDBOX_DENIED_PLATFORM`, `io_uring_*` + modern mount APIs (`open_tree`/`move_mount`/`fsopen`/etc.) blocked in `seccomp-bpf`, safe pre-`execve` `FD_CLOEXEC` descriptor cleanup, and extended environment injection blocklist (`ZDOTDIR`, `PYTHONINSPECT`, `NODE_EXTRA_CA_CERTS`, `PIP_*`, `NPM_CONFIG_*`, etc.).
- **MCP Stale-Catalog Invalidation & Client Profiles (`internal/catalog`, `internal/gateway`, `examples/clients/`):** `notifications/tools/list_changed` immediately marks cached catalogs stale (`Snapshot.Stale`), failing closed (`CATALOG_STALE`) in `GATEWAY` / `CONFINED` modes until `tools/list` refreshes; example configurations added for Claude Desktop, Codex, Gemini CLI, Cursor, and Antigravity.

### Implemented Prior (`0.5.0-mission05`)

- **Shared Crash-Durability & Exclusive Locking (`internal/safefs`):** Cross-process OS locks (`flock` / `LockFileEx`), atomic temp-sync-rename with POSIX parent-dir `fsync`, OS-atomic `O_CREATE|O_EXCL` claim writes (`removeOnError=false` fail-closed tombstones), fault-injection hooks (`BeforeSync`, `BeforeRename`), and strict duplicate-key/trailing-token JSON decode. Eliminated multi-process lock splits (`approval.ClaimSingleUse`), missing `clock-floor.json` rollback bypasses (`approval`, `identity`), and unlocked startup reads (`approval.Open` on Windows NTFS).
- **Tamper-Evident Audit v4, Key-Purpose Isolation & Signed Checkpoints (`internal/keyring`, `internal/audit`, `internal/checkpoint`):** Purpose-isolated Ed25519ctx keys (`PurposeCapability`, `PurposeCheckpoint`, `PurposeEvidence`), Schema v4 records (`ledger_id`, `snapshot_id`, `recovery_plan_id`) preserving v1–v3 compatibility, exclusive `OpenJournal` writer lock (`ErrJournalLocked`), non-destructive segment rotation with SHA-256 continuity linking, bounded forensic `SearchRecords`, and `Ed25519ctx` signed checkpoints detecting truncation, ledger swaps, and history rewrites.
- **Incident Reconstruction & Portable Offline Evidence (`internal/incident`, `internal/evidence`):** Correlated timelines explicitly separating `ObservedEvents`, `DerivedConclusions`, and `UnknownGaps` with deterministic classifications; secret-scrubbed Ed25519ctx-signed offline bundles explicitly labeled (`COMPLETE_JOURNAL`, `VERIFIED_PREFIX`, `SELECTED_EVENTS`, `PARTIAL_RECONSTRUCTION`) and offline-verified via `os.Root` containment against caller-pinned public keys.
- **Bounded `os.Root` Snapshots & Approval-Bound Recovery (`internal/snapshot`, `internal/recovery`, `internal/runtimeexec`, `internal/sandbox`):** Enrolled root validation (refusing `/`, drive roots, home directories, and KERNVEIL stores), content-addressed SHA-256 blob storage, `os.OpenRoot` traversal refusing symlinks/FIFOs/sockets/devices/reparse points, mandatory pre-exec & optional post-exec snapshot hooks in `runtimeexec`, `HostContext.WithRecoveryStores` isolation in Linux confinement, immutable `RecoveryPlan` manifests (`DomainRecovery` single-use approval required), non-destructive `PreviewPlan` conflict refusal, crash-consistent per-root recovery journaling (`PLANNED->APPLYING->RECOVERED_VERIFIED`), and explicit irreversibility limits.

### Implemented Prior (`0.4.0-mission04`)

- **Cryptographic Identity & Keyring (`internal/keyring`, `internal/identity`):** RFC 8032 `Ed25519ctx` key generation, rotation (`ROTATED`), revocation (`REVOKED`), external public-key trust registration, owner-only private seed storage separated from public `keyring.json`, domain-isolated cryptographic sessions (`kvs-*`), and persistent 5s monotonic `clock-floor.json` rollback protection.
- **Scoped Capabilities & Canonical Action Binding (`internal/capabilitytoken`):** Versioned, domain-separated (`"kernveil-cap-v1:" + domain`), short-lived, single-use/bounded signed bearer credentials bound to salted canonical `ActionDigest`, blocking cross-domain, cross-session, policy-changed, expired, key-revoked, and argument-tampered calls (`subtle.ConstantTimeCompare`).
- **Human Approval Workflow & OS-Atomic Replay Prevention (`internal/approval`, `internal/authorization`):** Bounded `PENDING` request queue (`DefaultMaxPending = 256`), arg scrubbing before disk storage, redacted inspection APIs, non-self-approval (`ErrSelfApproval`), 5-target revocation ledger (`revocations.json`), `OUTCOME_UNKNOWN` non-replayability, OS-atomic `O_CREATE|O_EXCL` claim tombstones (`32`-goroutine & `10`-process contention verified), and mandatory Schema v3 audit commits (`key_id`, `capability_id`, `approval_id`, `action_digest`).

- **MCP Protocol & Capability Firewall (`internal/protocol`, `internal/capability`, `internal/gateway`):** Bounded newline-delimited JSON-RPC 2.0 over stdio; rejects batches, duplicate JSON keys, oversized payloads, invalid UTF-8, trailing tokens, pre-init calls, server-initiated requests, and unnegotiated methods fail-closed (`-32601`).
- **Tool Fingerprinting & Persistent Trust (`internal/fingerprint`, `internal/tooltrust`, `internal/catalog`):** Binds tool definitions to `kernveil-tool-fingerprint-v1` (SHA-256 over canonical metadata + schema), invalidating trust immediately on drift or revocation.
- **Deterministic Authorization & Argument Validation (`internal/policy`, `internal/schema`):** Default-deny engine with explicit `DENY`-overrides-`ALLOW` precedence, bounded JSON Schema subset (`additionalProperties: false`, unsupported keywords fail closed), and non-dispatching simulation (`policy simulate`).
- **Supply-Chain Firewall & Installer Mediation (`internal/pkgid`, `internal/registry`, `internal/depgraph`, `internal/artifact`, `internal/provenance`, `internal/vuln`, `internal/supplypolicy`, `internal/installplan`, `internal/installer`, `internal/sbom`):** PEP 503/npm identity normalization, private-namespace zero-fallback routing, package/version age gates, streaming SHA-256/SRI verification, immutable plans (<= 24 h), CycloneDX 1.5 export (`RESOLVED_NOT_INSTALLED`), and fixed-argv mediation for lockfile `npm ci` and hash-pinned wheel `pip install`.
- **Unified Execution Runtime (`internal/runtimeexec`):** Single process supervisor interface (`ModeUnconfined` vs `ModeConfined`) powering `proxy`, `tools`, `install apply`, and `run`, sharing a single host-owned `*audit.Journal` with zero silent downgrades.
- **Kernel-Backed Linux Confinement (`internal/sandbox` on `linux/amd64`):** Six namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`), Landlock LSM (ABI >= 3), `PR_SET_NO_NEW_PRIVS`, zero retained capabilities (`CapEff == 0`), seccomp-BPF denylist, rlimits, FD `CloseOnExec` (`3..5`), `HostContext` protection against `HomeDir` and runtime state exposure, and two-phase `BoundaryEvidence` (`SessionID` + `/proc` attestation) before `exec`.
- **Tamper-Evident Audit Journal (`internal/audit`):** Sequential SHA-256 hash-chained JSONL records (`fsync` durably prior to dispatch), with pre-hash redaction and `audit verify`.

### Partial & Unsupported Boundaries

- **Bare-Metal / Distribution Linux:** Locally verified on WSL2 `6.6.87.2-microsoft-standard-WSL2` (`docker-desktop`) and CI-gated on GitHub Actions `ubuntu-latest` (`linux-kernel-enforcement` job).
- **Windows & macOS Native Confinement:** Unsupported; any `CONFINED` request (`run`, `proxy --profile`, `tools --profile`, `install apply --profile`) refuses fail-closed (`exit 2`).
- **Deferred Capabilities:** Streamable HTTP MCP transport ([ADR-0020](docs/adr/ADR-0020-streamable-http-feasibility.md), [ADR-0024](docs/adr/ADR-0024-streamable-http-deferral-and-m08-contract.md)), hardware HSM/TPM key sealing, `linux/arm64` / bare-metal distro confinement, and external third-party security audit (`v1.0.0` blockers).

---

## Architecture

```mermaid
flowchart TD
    Agent["AI Agent / CLI / Installer"] --> Gateway["KERNVEIL Security Gateway"]
    Gateway --> Policy["Policy and Trust Evaluation"]
    Policy --> Audit["Durable Authorization Audit"]
    Audit --> Runtime["Unified Execution Runtime"]
    Runtime --> Kernel["Linux Kernel Enforcement"]
    Kernel --> Workload["Confined Workload"]
```

Only commands routed explicitly through `kernveil` (`proxy`, `tools`, `install apply`, `run`) pass through policy, audit, and confinement; arbitrary actions invoked directly by an agent or user shell outside `kernveil` are not automatically intercepted. See [docs/architecture/unified-execution-runtime.md](docs/architecture/unified-execution-runtime.md) and [docs/security/runtime-trust-boundaries.md](docs/security/runtime-trust-boundaries.md).

---

## Quickstart

### Build from Source

```bash
git clone https://github.com/aaryx/kernveil.git
cd kernveil

go build -o kernveil ./cmd/kernveil
go build -o mockmcp ./testdata/mockmcp
```

### Verify Environment, Config, and MCP Mediation (Portable)

```bash
./kernveil version
./kernveil doctor --json
./kernveil policy validate --config configs/kernveil.example.json --json

# Discover upstream MCP tools and compute kernveil-tool-fingerprint-v1 hashes
./kernveil tools list --config configs/kernveil.example.json -- ./mockmcp

# Enroll an exact tool fingerprint explicitly before allowing calls
./kernveil trust enroll --trust .kernveil-trust/trust.json \
  --server local-workspace-mcp --tool fs_read --fingerprint <64-hex>

# Mediate MCP stdio session (GATEWAY mode) and verify hash-chained audit evidence
./kernveil proxy --config configs/kernveil.example.json -- ./mockmcp
./kernveil audit verify --audit .kernveil-audit/audit.jsonl --json
```

### Check Package Metadata (`PyPI` / `npm`)

```bash
./kernveil package check --registry pypi --name requests --json
```

### Confined Linux Execution & Confined MCP (`linux/amd64` with Landlock ABI >= 3)

```bash
./kernveil sandbox doctor --json

./kernveil sandbox init --workspace ./workspace --writable out \
  --executable /usr/bin/env --output ./sandbox-profile.json

./kernveil sandbox validate --profile ./sandbox-profile.json \
  --audit .kernveil-audit/audit.jsonl --state-dir .kernveil-sessions --json

./kernveil run --profile ./sandbox-profile.json \
  --audit .kernveil-audit/audit.jsonl --state-dir .kernveil-sessions \
  -- /bin/sh -c 'echo confined'

# Run upstream MCP server inside Linux confinement
./kernveil proxy --config configs/kernveil.example.json \
  --profile ./sandbox-profile.json --state-dir .kernveil-sessions -- ./mcp-server
```

---

## Platform Support

| Platform | Scope | Verification Evidence |
|---|---|---|
| `linux/amd64` (WSL2 `6.6.87.2-microsoft-standard-WSL2`) | Full portable core + `CONFINED` kernel + cgroups v2 boundary | Verified via `verify-linux.ps1` + `KERNVEIL_ENDURANCE_N=500` confined launches (`mean=55ms`) |
| `linux/amd64` (CI Ubuntu `ubuntu-latest`) | Full portable core + `CONFINED` + live `pip3`/`npm` + cgroups v2 | Automated required enforcement gate configured in [ci.yml](.github/workflows/ci.yml) |
| `windows/amd64` | Portable core + real offline `pip 26.2.1` & `npm 11.11.0` mediation | Verified (`go test -race ./...`, `78.5%` cross-package coverage across `42` packages, `govulncheck v1.10.0` / `gosec` clean); `CONFINED` exits `2` |
| `darwin/amd64` | Portable cross-build | `GOOS=darwin GOARCH=amd64 go build ./...` passes; native macOS runtime/sandbox unsupported (`CONFINED` exits `2`) |

---

## Security Model & Assumptions

- **Default Deny & Complete Mediation:** Missing rules evaluate to `DENY`; explicit `DENY` overrides `ALLOW`; invalid config, schema drift, corrupt trust store, failed audit commits, or unavailable kernel isolation controls all fail closed.
- **Separation of Host State & Workload:** `HostContext` validation rejects manual or generated sandbox profiles referencing user home directories or overlapping write access onto audit journals, session state, policy configs, or trust stores.
- **Trust Assumptions:** KERNVEIL defends against untrusted MCP tool servers, prompt-injected agent tool arguments, and confined child workloads within host kernel semantics. It does **not** defend against host `root` compromise, kernel vulnerabilities, or hardware side channels, and local hash chains require external checkpoints to prevent tail truncation by a disk-writing attacker.

---

## Measured Performance (`Mission 08.1`)

Measurements recorded on AMD Ryzen 5 5600H (`12` logical cores, `go1.27.4`) and `docker-desktop` WSL2 (`Linux 6.6.87.2-microsoft-standard-WSL2`):

- `BenchmarkCatalogLookup` (`tests/integration`): `41.84 ns/op` (`0 B/op`, `0 allocs/op`)
- `BenchmarkPolicyEvaluate` (`internal/policy`): `2,440 ns/op` (`256 B/op`, `7 allocs/op`; integration fast path `446.3 ns/op`; `1,000,000` endurance evals in `632 ms` = `1.58M ops/s`)
- `BenchmarkEvaluate` (`internal/typosquat`): `63,510 ns/op` (deterministic, zero ML/network)
- `BenchmarkSigstoreVerifyRooted` (`internal/provenance`): `5.19 ms/op` (`595.9 KB/op`, `4,929 allocs/op`; `200`-cycle endurance `p50=5.01 ms`, `p99=6.88 ms`)
- `BenchmarkGatewayMediatedToolCall` (`tests/integration`): `3.30 ms/op` (`10,000`-op endurance `p50=2.60 ms`, `p95=5.39 ms`, `p99=6.03 ms`, `330 ops/s`)
- `BenchmarkAuditAppend` (`internal/audit`, durable commit): `2.72 ms/op`; `BenchmarkAuditVerify10000Records`: `187.3 ms/op`; `100,000`-record verify: `2.46 s` (`675 B/record`)
- `TestAuthorization10kDecisionEndurance` (`n=10,000`): `p50=558.3 us`, `p95=8.92 ms`, `p99=9.94 ms`, `0` unauthorized
- `BenchmarkConfinedLaunch` & `TestEndurance_ConfinedLaunches` (WSL2 `linux/amd64`): `37.1 ms/op` & `mean=41 ms` (`n=200` uncontended, `p95=52 ms`, `p99=62 ms`); `1,000/1,000` launches passed (`mean=175 ms` under concurrent host CPU contention, `0` leftovers)

See [docs/verification/mission-08.1-performance-report.md](docs/verification/mission-08.1-performance-report.md) and [docs/verification/mission-08.1-endurance-report.md](docs/verification/mission-08.1-endurance-report.md).

---

## Testing & Verification

```bash
# Portable formatting, build, vet, race detector, and coverage
gofmt -l cmd internal testdata tests
go build ./...
go vet ./...
go test -race -count=1 ./...

# Windows full verification gate (requires .tools/go + MinGW-w64)
powershell -NoProfile -File scripts/dev/verify.ps1

# Linux kernel confinement & confined MCP verification via WSL2
powershell -NoProfile -File scripts/dev/verify-linux.ps1

# Security invariant mutation suites
powershell -NoProfile -File scripts/dev/mission01-mutation-tests.ps1
powershell -NoProfile -File scripts/dev/mission02-mutation-tests.ps1
powershell -NoProfile -File scripts/dev/mission031-mutation-tests.ps1
powershell -NoProfile -File scripts/dev/mission04-mutation-tests.ps1
powershell -NoProfile -File scripts/dev/mission05-mutation-tests.ps1
```

Documentation index: [docs/README.md](docs/README.md).

---

## Roadmap

- **Mission 07 (`v0.7.0-rc.1`, Completed):** Aligned `go.mod` (`github.com/aaryx/kernveil`), deterministic release builds (`internal/release`), build metadata (`internal/buildinfo`), SLSA L3 + Cosign release workflow, and user guides.
- **Mission 08 (`v0.8.0-rc.1`, Completed):** Rooted Fulcio/SCT/Rekor `sigstore-go` provenance + `TrustRootStore` (`ADR-0023`), fail-closed signed-by-default installers, `net/netip` SSRF hardening (`D-08-01`), subprocess exit/wait channel race fix (`D-08-03`, `D-08-04`), offline demo (`examples/demo/`), and independent reviewer package (`docs/security/external-review/README.md`).
- **Mission 08.1 (Completed Qualification Closure):** Closed `D-081-01`..`D-081-10`, lifted Windows cross-package coverage to `85.01%` (`11,840/13,928` statements), verified `75/75` security mutants and `9,863,636` fuzz executions (`36/36` targets), executed `1M`-eval endurance + compiled dependency SBOMs, and added [pilot-guide.md](docs/user-guides/pilot-guide.md) prior to maintainer-gated `v0.8.0-rc.2` / `v1.0.0`.
- **Post-Mission 08 (`v0.9.0` → `v1.0.0`):** See [docs/architecture/post-mission08-roadmap.md](docs/architecture/post-mission08-roadmap.md) for `linux/arm64` seccomp parity, bare-metal Linux distro matrix, hardened Streamable HTTP (`ADR-0024`), external third-party audit, and optional TPM/HSM sealing.

---

## Contributing & Security

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security Disclosure:** See [SECURITY.md](SECURITY.md) — please report vulnerabilities privately rather than opening public issues.

## License & Notices

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)). Third-party adapted engineering skills and archived research notices retain their upstream MIT / CC-BY-SA-4.0 licenses as documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
