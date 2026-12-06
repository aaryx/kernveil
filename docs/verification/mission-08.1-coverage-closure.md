# KERNVEIL Mission 08.1 — Coverage Closure Report (M081-014)

- **Scope:** Cross-package statement coverage (`-coverpkg=./cmd/...,./internal/...`) across the full KERNVEIL Go workspace, plus targeted failure-path, corruption, protocol, and platform-boundary additions.
- **Measurement Commands:**
  - Windows (`amd64`, Go 1.27.4): `go test -count=1 -coverpkg=<all-cmd-internal-pkgs> -coverprofile=coverage.out ./...` (`cmd/...`, `internal/...`, `tests/adversarial`, `tests/integration` — all packages passed).
  - Linux (`amd64`, WSL2 `docker-desktop`, kernel `6.6.87.2-microsoft-standard-WSL2`, Landlock ABI 3, seccomp, user/mount/pid/net/ipc/uts namespaces): per-package `-test.coverprofile` compiled with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -c -coverpkg=...` and executed inside each package directory inside WSL2.

## Aggregate Summary

| Platform | Hit Statements | Total Instrumented Statements | Aggregate Statement Coverage | Notes |
| --- | ---: | ---: | ---: | --- |
| Windows `amd64` | `11,840` | `13,928` | **`85.01%`** | Deduplicated across all `-coverpkg` package runs (`0` skipped/failed packages). Baseline at start of M08.1 cleanup was `82.37%` (`11,471 / 13,926`). |
| Linux `amd64` (WSL2) | `12,444` | `15,116` | **`82.32%`** | Excludes stage-2 `reexecConfined()` child execution inside `internal/sandbox` (`63.7%`), which executes inside spawned child processes without inheriting `-test.coverprofile`. |

> [!NOTE]
> The Linux denominator (`15,116` statements) exceeds Windows (`13,928` statements) by `1,188` statements due to `sandbox_linux.go`, `handshake_linux.go`, and Linux-only syscall/namespace/Landlock/seccomp paths. Inside `internal/sandbox` (`1,201 / 1,884 = 63.7%`), stage-1 supervisor orchestration and kernel-enforcement failure handling are instrumented, while child-side `reexecConfined()` executes inside subprocess `KERNVEIL_CONFINED_STAGE2=1` children rather than the test process's `-test.coverprofile`. On Windows, `cmd/kernveil/main.go` (`6` statements) is a trivial `os.Exit(cli.Run(...))` wrapper with CLI behavior tested through `cli.Run` (`82.4%` across `3,212` statements).

## Windows `amd64` Per-Package Breakdown (`85.01%`)

| Package | Hit | Total | Uncovered | Coverage |
| --- | ---: | ---: | ---: | ---: |
| `internal/capability` | 9 | 9 | 0 | 100.0% |
| `internal/supplychain` | 103 | 105 | 2 | 98.1% |
| `internal/fingerprint` | 72 | 76 | 4 | 94.7% |
| `internal/catalog` | 76 | 81 | 5 | 93.8% |
| `internal/typosquat` | 165 | 175 | 10 | 94.3% |
| `internal/sbom` | 96 | 103 | 7 | 93.2% |
| `internal/config` | 291 | 313 | 22 | 93.0% |
| `internal/incident` | 133 | 146 | 13 | 91.1% |
| `internal/authorization` | 96 | 106 | 10 | 90.6% |
| `internal/policy` | 203 | 224 | 21 | 90.6% |
| `internal/pkgid` | 195 | 216 | 21 | 90.3% |
| `internal/registry` | 243 | 269 | 26 | 90.3% |
| `internal/vuln` | 165 | 184 | 19 | 89.7% |
| `internal/release` | 236 | 265 | 29 | 89.1% |
| `internal/execution` | 103 | 116 | 13 | 88.8% |
| `internal/schema` | 230 | 259 | 29 | 88.8% |
| `internal/gateway` | 576 | 650 | 74 | 88.6% |
| `internal/buildinfo` | 54 | 61 | 7 | 88.5% |
| `internal/depgraph` | 318 | 363 | 45 | 87.6% |
| `internal/protocol` | 111 | 127 | 16 | 87.4% |
| `internal/provenance` | 584 | 672 | 88 | 86.9% |
| `internal/artifact` | 255 | 295 | 40 | 86.4% |
| `cmd/kernveil-release` | 44 | 51 | 7 | 86.3% |
| `internal/supplypolicy` | 279 | 324 | 45 | 86.1% |
| `internal/capabilitytoken` | 272 | 317 | 45 | 85.8% |
| `internal/checkpoint` | 144 | 169 | 25 | 85.2% |
| `internal/identity` | 318 | 374 | 56 | 85.0% |
| `internal/audit` | 405 | 477 | 72 | 84.9% |
| `internal/keyring` | 315 | 371 | 56 | 84.9% |
| `internal/sandbox` | 583 | 688 | 105 | 84.7% |
| `internal/snapshot` | 365 | 432 | 67 | 84.5% |
| `internal/installer` | 285 | 341 | 56 | 83.6% |
| `internal/tooltrust` | 186 | 223 | 37 | 83.4% |
| `internal/cache` | 147 | 177 | 30 | 83.1% |
| `internal/netguard` | 54 | 65 | 11 | 83.1% |
| `internal/approval` | 432 | 524 | 92 | 82.4% |
| `internal/cli` | 2,647 | 3,212 | 565 | 82.4% |
| `internal/installplan` | 147 | 179 | 32 | 82.1% |
| `internal/evidence` | 198 | 247 | 49 | 80.2% |
| `internal/safefs` | 140 | 179 | 39 | 78.2% |
| `internal/recovery` | 401 | 534 | 133 | 75.1% |
| `internal/runtimeexec` | 164 | 223 | 59 | 73.5% |
| `cmd/kernveil` | 0 | 6 | 6 | 0.0% |
| **Total** | **11,840** | **13,928** | **2,088** | **85.01%** |

## Linux `amd64` (WSL2 `docker-desktop`) Per-Package Breakdown (`82.32%`)

| Package | Hit | Total | Uncovered | Coverage |
| --- | ---: | ---: | ---: | ---: |
| `internal/capability` | 9 | 9 | 0 | 100.0% |
| `internal/supplychain` | 103 | 105 | 2 | 98.1% |
| `internal/fingerprint` | 72 | 76 | 4 | 94.7% |
| `internal/typosquat` | 165 | 175 | 10 | 94.3% |
| `internal/catalog` | 76 | 81 | 5 | 93.8% |
| `internal/sbom` | 96 | 103 | 7 | 93.2% |
| `internal/config` | 291 | 313 | 22 | 93.0% |
| `internal/authorization` | 96 | 106 | 10 | 90.6% |
| `internal/policy` | 203 | 224 | 21 | 90.6% |
| `internal/pkgid` | 195 | 216 | 21 | 90.3% |
| `internal/registry` | 243 | 269 | 26 | 90.3% |
| `internal/vuln` | 165 | 184 | 19 | 89.7% |
| `internal/release` | 236 | 265 | 29 | 89.1% |
| `internal/incident` | 130 | 146 | 16 | 89.0% |
| `internal/schema` | 230 | 259 | 29 | 88.8% |
| `internal/gateway` | 576 | 650 | 74 | 88.6% |
| `internal/buildinfo` | 54 | 61 | 7 | 88.5% |
| `internal/execution` | 104 | 118 | 14 | 88.1% |
| `internal/depgraph` | 318 | 363 | 45 | 87.6% |
| `internal/protocol` | 111 | 127 | 16 | 87.4% |
| `internal/provenance` | 584 | 672 | 88 | 86.9% |
| `internal/artifact` | 255 | 295 | 40 | 86.4% |
| `internal/runtimeexec` | 192 | 223 | 31 | 86.1% |
| `internal/capabilitytoken` | 272 | 317 | 45 | 85.8% |
| `internal/supplypolicy` | 278 | 324 | 46 | 85.8% |
| `internal/snapshot` | 371 | 434 | 63 | 85.5% |
| `internal/checkpoint` | 144 | 169 | 25 | 85.2% |
| `internal/identity` | 318 | 374 | 56 | 85.0% |
| `internal/audit` | 404 | 477 | 73 | 84.7% |
| `internal/keyring` | 312 | 371 | 59 | 84.1% |
| `internal/tooltrust` | 186 | 223 | 37 | 83.4% |
| `internal/cache` | 147 | 177 | 30 | 83.1% |
| `internal/netguard` | 54 | 65 | 11 | 83.1% |
| `internal/approval` | 432 | 524 | 92 | 82.4% |
| `internal/cli` | 2,642 | 3,212 | 570 | 82.3% |
| `internal/installplan` | 147 | 179 | 32 | 82.1% |
| `internal/safefs` | 140 | 173 | 33 | 80.9% |
| `cmd/kernveil-release` | 41 | 51 | 10 | 80.4% |
| `internal/evidence` | 196 | 247 | 51 | 79.4% |
| `internal/recovery` | 401 | 534 | 133 | 75.1% |
| `internal/installer` | 254 | 341 | 87 | 74.5% |
| `internal/sandbox` | 1,201 | 1,884 | 683 | 63.7% |
| **Total** | **12,444** | **15,116** | **2,672** | **82.32%** |

## Key Mission 08.1 Coverage & Defect Regressions Added
- **Supply Chain, Provenance & Packaging:** `D-081-01` (`EvaluatePlanMeta`, strict provenance flag wiring), `D-081-02` (unsigned PEP 740 outer repo spoofing removal), `D-081-03` (Ed25519ctx signed trust-root updates & revocation persistence ordering), `D-081-10` (`install apply` exit code `ExitPolicyDenied` mapping), plus `internal/provenance`, `internal/depgraph`, `internal/registry`, `internal/artifact`, `internal/vuln`, `internal/typosquat`, `internal/supplychain`, `internal/installplan`, `internal/cache`, `cmd/kernveil-release`.
- **Confinement, Execution & SSRF:** `D-081-06` (`ConfinedProcess.WaitDone()` / `Shutdown()` concurrency & handshake deadline guards), `D-081-09` (IANA 2024–2026 IPv6 prefixes, `Resolver`, `%zone` pre-DNS literal rejection), `internal/sandbox/hostcontext_m081_test.go`, `internal/execution/execution_m081_cov_test.go`.
- **Audit, Recovery, Gateway & CLI:** `D-081-05`/`D-081-07`/`D-081-08` (pre-dispatch recovery audit fail-closed, `.kernveil-*` snapshot self-exclusion), `internal/approval`, `internal/audit`, `internal/checkpoint`, `internal/evidence`, `internal/incident`, `internal/recovery`, `internal/snapshot`, `internal/keyring`, `internal/gateway` (`UPSTREAM_TOOL_IS_ERROR`, `UPSTREAM_RPC_ERR_*`, `logDiag` nil guard), `internal/protocol`, `internal/schema`, `internal/tooltrust`, and comprehensive CLI command family error/text/JSON coverage (`cli_m081_*_test.go`).
