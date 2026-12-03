# KERNVEIL Engineering Mission State

- **Active Phase Completed:** **Mission 06 (`0.6.0-mission06`)** — Comprehensive Security Assurance, Capability Closure, Engineering Hardening & Release Candidate Qualification
- **Mission 06 Status:** COMPLETE (`CONDITIONAL_GO` for Mission 07 — release tagging, Streamable HTTP, Fulcio/Rekor root trust)
- **Version:** `0.6.0-mission06`
- **External Go Runtime Dependencies:** `0` (`go list -m all` returns only `github.com/kernveil/kernveil`)
- **Confinement Status:** VERIFIED ON LINUX `6.6.87.2-microsoft-standard-WSL2` (`verify-linux.ps1` + `TestLinuxCgroupV2AggregateLimitsAndFailClosed`) & CI `ubuntu-latest` kernel gate (`set -euo pipefail`); native Windows/macOS fail closed (`exit 2`)
- **Next Phase:** Mission 07 (not started). Handoff: [docs/architecture/mission-07-handoff.md](../architecture/mission-07-handoff.md).

## Mission 06 Verification Snapshot

- **Defect Closure (`D-06-01` .. `D-06-06` + `stage2` netpoll/`FD_CLOEXEC`):** All remediated with TDD regression coverage (`CATALOG_STALE` fail-closed, strict `--offline`/`--no-index`/symlink-swap refusal, pure-Go `netguard` SSRF/DNS-rebinding guard, extended dangerous env blocklist, `io_uring_*` + modern mount seccomp denylist, `FD_CLOEXEC` teardown preserving Go netpoll, and pre-start cgroup v2 validation).
- **Capability Closure:** Real offline `pip` (`pip 26.2.1`) & `npm` (`npm 11.11.0` `--ignore-scripts`) staging and execution verified on Windows and wired into Ubuntu CI; zero-ML deterministic `internal/typosquat`; SLSA v1/PEP 740 unwrapping (`internal/provenance/bundles.go`); delegated Linux cgroups v2 budgets (`internal/sandbox/cgroup_linux.go`); client config examples (`examples/clients/`); Streamable HTTP ADR (`ADR-0020`).
- **Assurance Suites:** `72.7%` Windows total statement coverage (`41` packages, `0` excluded) + `83.3%` `cmd/kernveil` via `GOCOVERDIR` + Linux coverage (`sandbox` `60.4%`, `runtimeexec` `72.4%`, `installer` `71.2%`); `32/32` fuzz targets (`0` crashes); `7/7` security mutants killed (`MUT-03` uncovered & closed cross-journal splice gap); `gosec v2.30.0` (`0` un-excluded HIGH/MEDIUM), `govulncheck v1.1.4` (`No vulnerabilities found`), `actionlint v1.7.12` (`0` errors), tracked-file secret scan (`SECRET_HITS=0`); `10,000`-op & `200`-confined-launch endurance PASS; O(N^2) `approval` queue bottleneck fixed.

---

## Previous Phases

- **Active Phase Prior:** Mission 03 — Secure Execution Runtime (kernel-enforced filesystem,
  process, network, secret and resource containment on `linux/amd64`)
- **Mission 03 Status:** PARTIALLY COMPLETE
- **Confinement Status:** VERIFIED WITHIN DOCUMENTED LINUX PROFILE — WSL2 kernel
  `6.6.87.2-microsoft-standard-WSL2` only; native bare-metal Linux NOT RUN
- **Supply-Chain Enforcement Status:** PARTIALLY ENFORCED (unchanged from Mission 02; no new claims)
- **Mission 04 Readiness:** CONDITIONAL GO
- **Next Phase:** Mission 04. Not started. Handoff: `docs/architecture/mission-04-handoff.md`.

## Mission 03 evidence

- **Kernel mechanisms:** Landlock ABI 3 (filesystem), six namespaces (user/pid/mount/net/ipc/uts),
  credential drop, `no_new_privs`, seccomp-BPF denylist v1, rlimits; two-phase attested launch.
- **Native-kernel tests:** 25 PASS (allowed/denied fs, net isolation, env canary, `ptrace` EPERM from
  a real Go workload, timeout cleanup, rlimits, session persistence, attestation cross-check).
- **Suite:** 28 packages `ok` on Windows; full `-race` suite 28 packages `ok`; vet and gofmt clean;
  cross-builds `linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/arm64`.
- **Coverage:** 68.0% overall (Windows measurement); `internal/sandbox` 44.7% Windows / 45.1% Linux
  (stage-2 child not instrumented; coverage excludes only the helper test), `internal/cli` 55.5%.
- **Fuzzing:** 19 targets, ~5.32M executions, 0 crashes; new `FuzzProfileDecode`.
- **Mutation:** 5/5 security-control mutants killed after closing a supervisor-attestation test gap.
- **Endurance:** 100/100 confined launches, 64 ms each, 0 zombies, 0 survivors, 300 audit records,
  chain verified.
- **Blocked/NOT RUN:** native bare-metal Linux; real `pip`/`npm` mediation; `proxy --profile` gateway
  confinement (not implemented); `govulncheck` (tool refuses: “no go.mod file”); gosec,
  golangci-lint, gitleaks, osv-scanner (not installed).

## Mission 02 (previous phase)

- **Mission 02 Status:** PARTIALLY COMPLETE
- **Supply-Chain Enforcement Status:** PARTIALLY ENFORCED (within the documented mediated path)
- **Mission 03 Readiness (as recorded then):** CONDITIONAL GO
- **Go Baseline:** `go 1.24.0` in `go.mod`; workspace-local Go toolchain + MinGW under `.tools/`
- **External Go Runtime Dependencies:** `0` (`go list -m all` returns only the module itself)
- **Active Workspace Skills:** 20 skills, 45 integrity-verified files (`D:\Project\Skills`
  untouched, `skills.lock.json` unmodified); `verify.ps1` PASS; utility tests 32/32 PASS
- **Verification Gate (`scripts/dev/verify.ps1`):** PASS — gofmt, build, vet, cross-builds
  (`linux/amd64`, `darwin/amd64`, `windows/amd64`), full `-race` suite (28 packages), coverage,
  govulncheck (no vulnerabilities), skills verify
- **Coverage:** 78.6% overall cross-package (new code is larger and unevenly covered). Package-local:
  pkgid 88.4%, supplychain 87.0%, provenance 84.2%, depgraph 83.7%, vuln 81.4%, installplan 78.8%,
  sbom 78.6%, cache 77.4%, artifact 74.1%, supplypolicy 72.1%, gateway 68.5%, CLI 64.7%,
  installer 60.9%, registry 43.5%. Targets of 85%/90% were not met; no files excluded.
- **Fuzzing:** 9 Mission 02 targets, 2,482,831 executions, 0 crashes; Mission 01 targets preserved
- **Mutation testing:** 10/10 Mission 02 mutations detected after compilation; 8/8 Mission 01
  mutations re-detected; two equivalent mutations documented
- **Performance:** policy 537 ns/op (136 B, 4 allocs); p50 527 ns / p95 1.43 µs / p99 1.59 µs;
  artifact SHA-256 1,815.75 MB/s; plan digest 56.7 µs; 200-node lock parse 1.055 ms
- **Endurance:** 10,000 policy decisions, 5,000 allow / 5,000 deny expected and observed, 0 incorrect,
  goroutines 2→2. Policy-only; no 10k mediated-install claim.
- **Platform:** Windows AMD64 runtime and CLI subprocess acceptance PASS; Linux/macOS cross-build PASS;
  native Linux/macOS runtime `NOT RUN`
- **Installer:** two mediated operations implemented and authorization-tested; real `npm`/`pip`
  dispatch `NOT RUN`; mediator is not OS confinement
- **Provenance:** fail-closed `UnsupportedProvider` default; local Ed25519 profile only; Sigstore/
  SLSA `NOT IMPLEMENTED`
- **MCP integration:** no structured install capability; installs via arbitrary upstream tools are
  unmediated
- **Repository State:** branch `main`, **zero commits**, entire tree untracked, no remote. No
  publication/push; no toolchains staged.
- **Open gaps:** D-02-03 coverage, D-02-04 real installer execution, D-02-05 Sigstore, D-02-06
  similarity scoring, D-02-07 MCP integration, D-02-08 scanner matrix. D-01-07 closed as intentional
  cryptographic domain separation.


---

## Mission 03.1 State (`0.3.1-mission03.1`)

- **Version:** `0.3.1-mission03.1`
- **Unified Runtime:** `internal/runtimeexec` mediates both `ModeUnconfined` and `ModeConfined` processes with no silent downgrade.
- **Confined MCP & Installer:** `proxy --profile`, `tools list|inspect --profile`, and `install apply --profile` verified end-to-end on Windows (`fail-closed` refusal) and `docker-desktop` WSL2 `Linux 6.6.87.2-microsoft-standard-WSL2 x86_64` (`PASS`).
- **Verification Snapshot:**
  - Windows `verify.ps1`: `gofmt`, `build`, `vet`, `linux/darwin/windows` cross-builds, `-race` (`29` packages), `75.6%` cross-package coverage, `govulncheck` clean (`No vulnerabilities found`), `scripts/skills/verify.ps1` (`20` skills, `45` files), `scripts/skills/test-utilities.ps1` (`32/32`).
  - Linux (`docker-desktop` WSL2): `sandbox.test` (`0` skips in kernel gates), `sandbox-cov.test` `55.5%` (`0` excluded), `runtimeexec` `67.4%`, `installer` `85.6%`, `cli` `58.3%`, `integration.test` (`TestConfinedMCPGateway_EndToEnd`), `1,000`-launch endurance (`55.22s`, mean `55ms`), `BenchmarkConfinedLaunch` (`23.31–23.69 ms/op`).
  - Mutations: `6/6` `M031-01`..`M031-06` `CAUGHT (KILLED)`; Fuzzing: `9/9` targets, `0` crashes (`10s` each).
  - Remaining `NOT RUN`: conventional distribution Linux kernel, real upstream `pip`/`npm` execution (absent in `docker-desktop`), `gosec`/`golangci-lint`/`gitleaks`/`osv-scanner`/`semgrep` (not installed locally).

---

## Mission 04 State (`0.4.0-mission04`)

- **Version:** `0.4.0-mission04`
- **External Go Runtime Dependencies:** `0` (`go list -m all` -> `github.com/kernveil/kernveil` only)
- **Active Workspace Skills:** `20` skills, `45` files (`scripts/skills/verify.ps1` `PASS`, `scripts/skills/test-utilities.ps1` `32/32 PASS`, `D:\Project\Skills` `2,185` files unchanged)
- **Implemented Modules:** `internal/keyring`, `internal/identity/session.go`, `internal/capabilitytoken`, `internal/approval`, `internal/authorization`, Policy `REQUIRE_APPROVAL` + `DENY` finality (`internal/policy`), Schema v3 hash chain (`internal/audit`), `HostContext.WithAuthStores` (`internal/sandbox`), integrated across `gateway`, `installer`, `runtimeexec`, and CLI (`identity`, `capability`, `approval`, `session create|revoke`).
- **Verification Snapshot:**
  - Windows `scripts/dev/verify.ps1`: `PASS` (`gofmt`, `go build ./...`, `go vet ./...`, cross-builds `linux/amd64`, `darwin/amd64`, `windows/amd64`, `34` test packages `-race`, `73.1%` overall statement coverage, `govulncheck` clean `No vulnerabilities found.`).
  - Linux (`docker-desktop` WSL2 `6.6.87.2-microsoft-standard-WSL2`, Landlock ABI 3): `scripts/dev/verify-linux.ps1` -> `ALL LINUX KERNEL GATES PASSED` (includes `TestLinuxConfinedChildCannotReadKeyringOrApprovalCanaries` and `TestClaimSingleUseCrossProcessOnceOnly`).
  - Fuzzing (`6` targets, `10s` each): `3,880,709` executions, `0` crashes.
  - Mutation (`scripts/dev/mission04-mutation-tests.ps1`): `10/10` security invariants killed; Mission 03.1 mutations: `6/6` killed.
  - Endurance (`TestAuthorization10kDecisionEndurance`): `10,000` decisions, `0` unauthorized, `p50=1.5524ms`, `p95=13.7334ms`, `p99=15.2029ms`.
- **Open Non-Blocking Gaps:** `73.1%` overall coverage (defensive OS/I/O error branches unexercised, below `85%`/`90%` stretch target); real upstream `pip`/`npm` and bare-metal distribution Linux remain `NOT RUN` locally (`ubuntu-latest` CI workflow active).

