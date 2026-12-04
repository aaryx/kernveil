# KERNVEIL

**Trust Nothing. Enforce Everything.**

[![Status: Experimental Pre-Release](https://img.shields.io/badge/status-experimental%20%2F%20pre--release-amber.svg)](CHANGELOG.md)
[![Go: 1.27.4](https://img.shields.io/badge/Go-1.27.4-00ADD8.svg)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-linux%2Famd64%20(confined)%20%7C%20windows%20%7C%20macos%20(portable)-slate.svg)](docs/verification/platform-compatibility.md)

KERNVEIL is a deterministic, zero-runtime-AI security runtime and mediation platform for autonomous AI coding agents, implemented in pure Go (`go list -m all` contains zero third-party runtime modules).

> **Development Status (`v0.7.0-rc.1` Pre-Release Candidate):** Experimental release-candidate qualification build under active development (`github.com/aaryx/kernveil`). KERNVEIL has **not** undergone an independent third-party security audit; use `linux/amd64` with `CONFINED` mode whenever process isolation is required, and verify all downloaded release binaries against `SHA256SUMS`, Cosign OIDC bundles, and GitHub SLSA Build Provenance per [docs/user-guides/verify-release.md](docs/user-guides/verify-release.md). See [SECURITY.md](SECURITY.md) and [docs/security/runtime-limitations.md](docs/security/runtime-limitations.md).

## Installation & Quick Start

- **Linux / macOS / Windows Verified Installers:** See [docs/user-guides/installation.md](docs/user-guides/installation.md) (`scripts/install/install.sh`, `scripts/install/install.ps1`).
- **Source Toolchain Install (`Go 1.24+`):** `go install github.com/aaryx/kernveil/cmd/kernveil@v0.7.0-rc.1`
- **Quick Start & MCP Client Guides:** [docs/user-guides/quick-start.md](docs/user-guides/quick-start.md) & [docs/user-guides/mcp-clients.md](docs/user-guides/mcp-clients.md).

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

### Implemented (`0.6.0-mission06`)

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
- **Deferred Capabilities:** Streamable HTTP MCP transport ([ADR-0020](docs/adr/ADR-0020-streamable-http-feasibility.md)), Fulcio/Rekor embedded trust-root inclusion proofs, hardware HSM/TPM key sealing, and signed release binaries/git tags (`v0.7.0+`).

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
| `linux/amd64` (WSL2 `6.6.87.2-microsoft-standard-WSL2`) | Full portable core + `CONFINED` kernel + cgroups v2 boundary | Verified via `verify-linux.ps1` (`sandbox` `60.4%`, `runtimeexec` `72.4%`, `installer` `71.2%` Linux coverage, `200`-launch endurance) |
| `linux/amd64` (CI Ubuntu `ubuntu-latest`) | Full portable core + `CONFINED` + live `pip3`/`npm` + cgroups v2 | Automated required enforcement gate configured in [ci.yml](.github/workflows/ci.yml) |
| `windows/amd64` | Portable core + real offline `pip 26.2.1` & `npm 11.11.0` mediation | Verified (`go test -race ./...`, `72.7%` aggregate statement coverage across `41` packages + `83.3%` `cmd/kernveil` via `GOCOVERDIR`); `CONFINED` exits `2` |
| `darwin/amd64` | Portable cross-build | `GOOS=darwin GOARCH=amd64 go build ./...` passes; native macOS runtime/sandbox unsupported (`CONFINED` exits `2`) |

---

## Security Model & Assumptions

- **Default Deny & Complete Mediation:** Missing rules evaluate to `DENY`; explicit `DENY` overrides `ALLOW`; invalid config, schema drift, corrupt trust store, failed audit commits, or unavailable kernel isolation controls all fail closed.
- **Separation of Host State & Workload:** `HostContext` validation rejects manual or generated sandbox profiles referencing user home directories or overlapping write access onto audit journals, session state, policy configs, or trust stores.
- **Trust Assumptions:** KERNVEIL defends against untrusted MCP tool servers, prompt-injected agent tool arguments, and confined child workloads within host kernel semantics. It does **not** defend against host `root` compromise, kernel vulnerabilities, or hardware side channels, and local hash chains require external checkpoints to prevent tail truncation by a disk-writing attacker.

---

## Measured Performance (`0.6.0-mission06`)

Measurements recorded on AMD Ryzen 5 5600H (`12` logical cores) and `docker-desktop` WSL2 (`Linux 6.6.87.2`). Workloads measure isolated Go benchmarks and bounded endurance suites:

- `BenchmarkCatalogLookup` (`tests/integration`): `38.18 ns/op` (`0 B/op`, `0 allocs/op`)
- `BenchmarkPolicyEvaluate` (`internal/policy`): `802.3 ns/op` (`256 B/op`, `7 allocs/op`; integration hot path `362.1 ns/op`)
- `BenchmarkEvaluate` (`internal/typosquat`): `94,062 ns/op` (deterministic, zero ML/network)
- `BenchmarkGatewayMediatedToolCall` (`tests/integration`): `2.515 ms/op` (`TestMission01_LatencyDistribution` `n=1000`: `p50=2.605 ms`, `p95=3.568 ms`, `p99=6.050 ms`)
- `BenchmarkAuditAppend` (`internal/audit`, fsync durable): `1.463 ms/op`; `BenchmarkAuditVerify10000Records`: `272.0 ms/op`
- `TestAuthorization10kDecisionEndurance` (`n=10,000`): `p50=999.5 us`, `p95=9.369 ms`, `p99=12.546 ms`, `0` unauthorized
- `TestEndurance_ConfinedLaunches` (`n=200`, WSL2 Linux): `mean=36 ms`, `p50=38 ms`, `p95=50 ms`, `p99=60 ms`, `max=61 ms`

See [docs/verification/mission-06-performance-report.md](docs/verification/mission-06-performance-report.md) and [docs/verification/mission-06-endurance-report.md](docs/verification/mission-06-endurance-report.md).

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

- **Mission 04 (`0.4.0-mission04`, Completed):** Cryptographic session identity, scoped capability authorization, human approval workflow, OS-atomic replay prevention, and revocation.
- **Mission 05 (`0.5.0-mission05`, Completed):** Crash-durability hardening (`safefs`), Audit v4 + exclusive writer locks, signed purpose-bound checkpoints, incident reconstruction, offline evidence bundles, `os.Root` bounded snapshots, and conflict-aware `DomainRecovery` rollback.
- **Mission 06 (`0.6.0-mission06`, Completed):** Security defect closure (`CATALOG_STALE`, SSRF `netguard`, `io_uring` seccomp, `FD_CLOEXEC`, `--offline`/`--no-index`), real offline `pip`/`npm` cache staging, deterministic typosquatting, SLSA v1/PEP 740 provenance unwrapping, delegated cgroups v2 quotas, `32/32` fuzzing, `7/7` security mutants, and CI hardening (`actionlint`, `gosec`, `govulncheck`, `gitleaks`).
- **Mission 07 (`v0.7.0-rc.1`, Release Engineering):** Aligned `go.mod` identity (`github.com/aaryx/kernveil`), deterministic pure-Go cross-platform build/archive builder (`internal/release` + `cmd/kernveil-release`), `internal/buildinfo`, bit-for-bit reproducibility verification, CycloneDX/SPDX SBOM + keyless Sigstore Cosign & SLSA Build Provenance CI pipeline (`.github/workflows/release.yml`), fail-closed `install.sh` / `install.ps1`, and user guides.
- **Mission 08 (Planned):** Streamable HTTP MCP transport (`ADR-0020`), embedded Fulcio/Rekor root verification, and incremental `os.Root` adoption.

---

## Contributing & Security

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security Disclosure:** See [SECURITY.md](SECURITY.md) — please report vulnerabilities privately rather than opening public issues.

## License & Notices

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)). Third-party adapted engineering skills and archived research notices retain their upstream MIT / CC-BY-SA-4.0 licenses as documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
