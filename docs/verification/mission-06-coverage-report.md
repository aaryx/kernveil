# Mission 06 Test Coverage Report (`M06-026 / M06-027`)

**Mission Version:** `0.6.0-mission06`

## 1. Whole-Repository & Subprocess Statement Coverage Summary

| Platform / Scope | Command | Aggregate / Observed Result | Notes |
|---|---|---|---|
| **Windows `amd64` (full Go suite)** | `go test -count=1 -coverprofile=.artifacts\cov_win.out ./...` | **`72.7%` total statements** across all 38 `internal/*` + `cmd/kernveil` packages | Zero packages failed; `cmd/kernveil` measured separately via `GOCOVERDIR` (see below). |
| **CLI Subprocess `GOCOVERDIR` (`cmd/kernveil`)** | `go build -cover ./cmd/kernveil` + `go tool covdata percent` | **`83.3%` of statements** in `github.com/kernveil/kernveil/cmd/kernveil` | Verified via `TestSubprocessCLI_GOCOVERDIR` + live CLI multi-command execution (`version`, `init`, `doctor`, `policy validate`, `identity init`, `sandbox doctor`). |
| **Linux `amd64` (`docker-desktop` WSL2, Kernel `6.6.87.2`)** | `-covermode=atomic` compiled Linux binaries | `internal/sandbox`: **`60.4%`**; `internal/runtimeexec`: **`72.4%`**; `internal/installer`: **`71.2%`** | Captures `//go:build linux && amd64` confinement code (`stage2_linux.go`, `handshake_linux.go`, `cgroup_linux.go`, `seccomp_linux.go`, `landlock_linux.go`) excluded on Windows. |

## 2. Per-Package Statement Coverage Breakdown (`Windows amd64`)

| Package | Statement Coverage | Tier / Notes |
|---|---|---|
| `internal/capability` | **100.0%** | Full policy capability mapping |
| `internal/fingerprint` | **94.7%** | Canonical MCP tool schema fingerprinting |
| `internal/config` | **92.0%** | Fail-closed config & rule validation |
| `internal/pkgid` | **88.4%** | Strict npm/PyPI package identifier parsing |
| `internal/supplychain` | **87.6%** | Supply-chain orchestrator |
| `internal/typosquat` | **87.4%** | Deterministic confusable & edit-distance detector |
| `internal/supplypolicy` | **87.3%** | Supply-chain policy + typosquat risk binding |
| `internal/artifact` | **84.1%** | Multi-algorithm strongest-digest store + SSRF transport |
| `internal/policy` | **83.9%** | Default-deny deterministic policy engine |
| `internal/schema` | **83.8%** | Closed JSON Schema validator |
| `internal/depgraph` | **83.7%** | Lockfile & requirements graph construction |
| `internal/netguard` | **82.8%** | SSRF / DNS-rebinding & TLS transport guard |
| `internal/catalog` | **81.5%** | Versioned catalog + `Stale` invalidation |
| `internal/registry` | **80.7%** | PyPI / npm metadata normalization & fetcher |
| `internal/authorization` | **80.2%** | Crypto session/approval/capability service |
| `internal/incident` | **79.5%** | Incident reconstruction & timeline builder |
| `internal/protocol` | **79.5%** | Bounded JSON-RPC framing |
| `internal/installer` | **79.0%** | Offline `npm`/`pip` mediation, staging & confined runner |
| `internal/capabilitytoken` | **78.9%** | Ed25519 single-use capability tokens |
| `internal/installplan` | **78.8%** | Digest-bound installation plans |
| `internal/vuln` | **78.8%** | OSV / fixture vulnerability client (`netguard`-bound) |
| `internal/sbom` | **78.6%** | CycloneDX/SPDX SBOM generation |
| `internal/audit` | **78.6%** | Hash-chained append-only JSONL journal |
| `internal/tooltrust` | **78.5%** | Persistent tool fingerprint trust store |
| `internal/gateway` | **78.1%** | MCP protocol proxy & stale-catalog fail-closed gate |
| `internal/cache` | **77.4%** | Local metadata cache |
| `internal/keyring` | **77.1%** | Multi-purpose Ed25519 keyring |
| `internal/approval` | **76.5%** | Dual-control approval queue & atomic claim tombstones |
| `internal/snapshot` | **75.8%** | Bounded regular-file workspace snapshotting |
| `internal/evidence` | **75.3%** | Signed offline forensic bundle export & verify |
| `internal/provenance` | **74.7%** | SLSA v1.x / DSSE / PEP 740 verification |
| `internal/execution` | **72.4%** | Confined/direct command dispatch wrapper |
| `internal/checkpoint` | **71.6%** | Signed journal checkpoints & continuity |
| `internal/identity` | **70.3%** | Ephemeral session identity binding |
| `internal/safefs` | **68.7%** | Symlink-safe atomic writes & exclusive locks |
| `internal/recovery` | **66.5%** | Conflict-aware recovery planning & apply |
| `internal/runtimeexec` | **60.2%** (`72.4%` Linux) | Linux `CONFINED` & `GATEWAY` command dispatch |
| `internal/cli` | **58.8%** | Command dispatcher & terminal JSON formatting |
| `internal/sandbox` | **57.4%** (`60.4%` Linux) | Linux confinement & portable profile verification |

**Coverage Accounting Honesty:**
- Platform-conditional gaps (such as `//go:build linux` confinement helpers on Windows `57.4%` vs Linux `60.4%`, or Windows NTFS `lock_windows.go` vs POSIX `lock_unix.go`) are measured honestly without file exclusions.
- Long-running interactive stdio loop branches in `cmd/kernveil` (`83.3%` via `GOCOVERDIR`) and `cli` (`58.8%`) are exercised via separate `TestConfinedMCPGateway_EndToEnd`, `TestJourney*`, and `TestSubprocessCLI_GOCOVERDIR` harnesses.
