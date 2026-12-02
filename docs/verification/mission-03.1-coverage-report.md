# Mission 03.1 Statement & Integration Coverage Report

**Mission:** 03.1  
**Baseline (Mission 03):** Cross-package statement coverage `68.0%`; Linux `sandbox` coverage `45.1%` (with `3` tests skipped under `-cover`).

---

## 1. Windows Full-Suite Cross-Package Coverage (`scripts/dev/verify.ps1`)

Measured across all 28 library/command packages via `-coverpkg=... -coverprofile=coverage.out`:
- **Cross-package total:** `75.6%` of statements (up `+7.6` percentage points from `68.0%`).

Measured per-package Windows statement coverage (`task-1022` / latest baseline):

| Package | Coverage | Notes |
|---|---|---|
| `internal/capability` | `100.0%` | Capability firewall |
| `internal/fingerprint` | `94.7%` | Tool metadata hashing |
| `internal/pkgid` | `88.4%` | Package identifier parsing |
| `internal/supplychain` | `87.0%` | Supply-chain evaluation |
| `internal/catalog` | `85.7%` | Catalog normalization/pagination |
| `internal/policy` | `85.0%` | Deterministic authorization engine |
| `internal/provenance` | `84.2%` | Attestation parsing/checks |
| `internal/schema` | `83.8%` | JSON Schema validation |
| `internal/audit` | `83.6%` | Hash-chained audit journal |
| `internal/depgraph` | `83.7%` | Lockfile & manifest graph |
| `internal/vuln` | `81.4%` | Vulnerability evaluation |
| `internal/protocol` | `79.5%` | MCP JSON-RPC parser |
| `internal/installplan` | `78.8%` | Installation plan binding |
| `internal/tooltrust` | `78.4%` | Persistent trust state |
| `internal/sbom` | `78.6%` | CycloneDX generation |
| `internal/cache` | `77.4%` | Bounded metadata cache |
| `internal/artifact` | `74.1%` | SHA-256 verification |
| `internal/execution` | `72.4%` | Unconfined process runner |
| `internal/supplypolicy` | `72.1%` | Supply-chain policy |
| `internal/config` | `70.3%` | Config schema/loading |
| `internal/gateway` | `68.9%` | MCP security gateway |
| `internal/installer` | `67.2%` | Installer mediator (Windows host; `85.6%` on Linux) |
| `internal/cli` | `61.0%` | CLI dispatch & subcommands |
| `internal/identity` | `59.1%` | Identity binding |
| `internal/sandbox` | `56.9%` | Portable validation & stubs on Windows |
| `internal/runtimeexec` | `56.7%` | Unified runtime on Windows (`67.4%` on Linux) |
| `internal/registry` | `43.5%` | Upstream registry client (mock HTTP adapters) |

---

## 2. Linux (`docker-desktop` WSL2) Native Package Coverage

Compiled with `GOOS=linux GOARCH=amd64 go test -cover -c` and executed inside `docker-desktop` WSL2:
- `internal/sandbox`: **`55.5%`** of statements (up from `45.1%`), with **zero tests excluded** (fixed Mission 03 defect `D-03-04` by routing `TMPDIR`/`GOCOVERDIR` for helper child test binaries only during `-cover` runs).
- `internal/installer`: **`85.6%`** of statements (exercises real Linux `ConfinedRunner` + preflight).
- `internal/execution`: **`71.0%`** of statements.
- `internal/gateway`: **`68.9%`** of statements.
- `internal/runtimeexec`: **`67.4%`** of statements (exercises `TestModeConfined_EndToEndOnLinux`).
- `internal/cli`: **`58.3%`** of statements.

### Known Stage-2 Confinement Coverage Floor
Inside `internal/sandbox/stage2_linux.go`, lines executed *after* installing Landlock + dropping `TMPDIR`/`GOCOVERDIR` environment variables and issuing `syscall.Exec` cannot flush Go coverage counters to host disk without punching a write hole into the sandbox. That intentional security boundary accounts for the remaining uncovered statements inside `stage2_linux.go` and post-exec error branches.

---

## 3. Live Confined CLI Integration Coverage (`go build -cover` + `GOCOVERDIR`)

Built `.artifacts/linux-bin/kernveil-cover` (`GOOS=linux GOARCH=amd64 go build -cover ./cmd/kernveil`) and ran end-to-end `sandbox doctor`, `sandbox init`, `sandbox validate`, `init`, `tools list --profile`, `proxy --profile`, `audit verify`, and `session list` inside `docker-desktop` WSL2 with `GOCOVERDIR` on host-mounted `.artifacts/linux-cov/cli`:

Measured via `go tool covdata percent`:
- `cmd/kernveil`: `83.3%`
- `internal/catalog`: `66.2%`
- `internal/audit`: `64.5%`
- `internal/protocol`: `59.8%`
- `internal/fingerprint`: `48.7%`
- `internal/sandbox` (supervisor path): `48.0%`
- `internal/gateway`: `43.1%`
- `internal/identity`: `39.4%`
- `internal/config`: `35.8%`
- `internal/policy`: `20.7%`
- `internal/runtimeexec`: `17.0%`
- `internal/cli`: `14.8%`
- `internal/tooltrust`: `11.7%`
