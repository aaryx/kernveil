# KERNVEIL Engineering Mission State

- **Active Phase Completed:** **Release Authorization RC.3 (`v0.8.0-rc.3` Published Pre-Release)** — Exact-Revision Release Qualification, Tag Publication, Multi-Platform Provenance Verification & Internal Feature Freeze Closure
- **Current Pre-Release Status:** COMPLETE (`v0.8.0-rc.3` PUBLISHED & VERIFIED via [`KERNVEIL Release` `47768772304`](https://github.com/aaryx/kernveil/actions/runs/47768772304) at exact commit [`c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`](https://github.com/aaryx/kernveil/commit/c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9); all `11` assets, `SHA256SUMS`, `8` SLSA Build Provenance attestations, and `3` rooted Sigstore bundles verified offline; `v0.7.0-rc.1`, `v0.8.0-rc.1`, and `v0.8.0-rc.2` untouched; `protect-release-tags` `#28849137` + `protect-main-history` `#28579709` active; internal feature freeze remains enforced and `v1.0.0` GA remains blocked pending [mission-10-handoff.md](../verification/mission-10-handoff.md))
- **RC.3 Closure & Prior Phase Reports:** [rc3-release-closure-report.md](../verification/rc3-release-closure-report.md) | [rc3-release-skill-execution-matrix.md](../skills/rc3-release-skill-execution-matrix.md) | [mission-09.2-closure-report.md](../verification/mission-09.2-closure-report.md) | [mission-10-handoff.md](../verification/mission-10-handoff.md)
- **Prior Phase:** **Mission 08.1 (`v0.8.0-rc.2` Published Pre-Release)** — Final Engineering Closure, Repository Governance, Comprehensive Security Verification, Developer Adoption & Stable Release Qualification
- **Mission 08.1 Status:** COMPLETE (`v0.8.0-rc.2` PUBLISHED & VERIFIED via `release.yml` run `47605199418` at `a84f3416d5a2184150605265c7585a37c41cc640`; `v0.7.0-rc.1` and `v0.8.0-rc.1` untouched)
- **Prior Published Releases:** `v0.8.0-rc.1` (`863fed3`) & `v0.7.0-rc.1` (`bf4a1bf`) preserved untouched; all 11 live `v0.8.0-rc.1` assets, `gh attestation verify`, and rooted Sigstore verification re-verified (`mission-08.1-release-verification-matrix.md`)
- **Mission 08.1 Assurance Highlights:**
  - **Defect Closure (`D-081-01`..`D-081-10`):** Mandatory `EvaluatePlanMeta`, PEP 740 unsigned fallback removal, `Ed25519ctx` signed `TrustRootStore` updates + atomic `RevokeRoot`, `install.sh`/`install.ps1` + `release.yml` hardening, `HostContext` + `.kernveil-*` snapshot exclusion, `WaitDone`/`Shutdown` + stage-2 deadline closure, pre-dispatch `RECOVERY_APPROVED` audit enforcement, RFC 9637/9602 IPv6 + pre-DNS zone literal SSRF closure, and CLI `ExitPolicyDenied` parity.
  - **Cross-Package Coverage & Testing:** Windows `amd64` `85.01%` (`11,840/13,928` statements, `0` skipped/excluded); WSL2 `linux/amd64` `82.32%` (`12,444/15,116`, with child re-exec behavior honestly documented); `75 / 75` security mutants KILLED (`45/45` shipped scripts + `30/30` historical/M08.1 suite); `36 / 36` fuzz targets PASS (`9,863,636` execs, `0` crashes); `govulncheck v1.10.0` (`0` vulns Windows & Linux), `actionlint` (`0`), hardened `gosec` (`-exclude` pruned of `G104` -> `0`); compiled CycloneDX/SPDX SBOMs (`68` external modules, `0` ML/LLM deps).
  - **Endurance & Interop:** `TestM081_LongDurationEndurance` (`1,000,000` policy evals in `632ms`, `100,000` audit appends + `VerifyFile`, `10,000` MCP gateway calls, `200` rooted Sigstore checks, `2->2` goroutines), `10,000` authz decisions, `100` recovery cycles, `1,000` WSL2 confined launches (`0` leftovers), timed `738ms` 7-step dev onboarding, and [pilot-guide.md](../user-guides/pilot-guide.md).

## Prior Phase: Mission 08 (`v0.8.0-rc.1`) — Historical Context
- **Mission 08 Status:** COMPLETE (`v0.8.0-rc.1` PUBLISHED & VERIFIED at commit `863fed3` via `release.yml` run `47376579848`; `v0.7.0-rc.1` left untouched)
- **Version:** `v0.8.0-rc.1` published GitHub Pre-Release (`https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.1`, `11` signed/attested assets; `v0.8.0-rc.1-dev` default source dev build)
- **Prior Published Release (`v0.7.0-rc.1`):** Untouched at `bf4a1bfa8b9625949b2553777041b05fd2f9b0ec` (all 11 assets audited in `docs/verification/mission-08-published-release-audit.md`)
- **Go Module Path & Dependencies:** `github.com/aaryx/kernveil` (`github.com/sigstore/sigstore-go@v1.4.1` Apache-2.0 adopted solely for offline/rooted Fulcio+SCT+Rekor provenance verification per [ADR-0023](../adr/ADR-0023-rooted-sigstore-verification.md); **zero** runtime ML/LLM/embeddings/vector-DB modules; `0` findings in `govulncheck v1.10.0` symbol scan on Windows & Linux)
- **Confinement Status:** VERIFIED ON WSL2 LINUX `6.6.87.2-microsoft-standard-WSL2` (`verify-linux.ps1` + `KERNVEIL_ENDURANCE_N=500` confined launches PASS `mean=55ms`) & CI `ubuntu-latest`; `windows`, `darwin`, and `linux/arm64` fail closed (`exit 2`); Streamable HTTP deferred (`ADR-0024`).
- **Independent Audit Posture:** Prepared reviewer package ([docs/security/external-review/README.md](../security/external-review/README.md)), **no** independent third-party audit has been completed yet.
- **Next Phase:** Post-Mission 08 roadmap ([docs/architecture/post-mission08-roadmap.md](../architecture/post-mission08-roadmap.md)) (`v0.9.0` → `v1.0.0` GA).

## Mission 08 Verification Snapshot

- **Rooted Runtime Sigstore Verification & Trust Root Lifecycle (`internal/provenance`, `internal/cli`, `ADR-0023`):** `TrustRootStore` (`provenance root init|update|revoke|retire|status`, anti-rollback checks, atomic replacement, symlink refusal) + `SigstoreProvider` (`sigstore-go v1.4.1`) verified on real `v0.7.0-rc.1` Fulcio/Rekor bundles + negative tamper matrix.
- **Secure-by-Default Installers (`scripts/install/`):** `install.sh` & `install.ps1` enforce `cosign verify-blob` or `gh attestation verify` against `aaryx/kernveil` release workflows by default; dev bypass flags isolated strictly to local rehearsal dirs.
- **Security Remediations (`D-08-01`..`D-08-06`):** Hardened `internal/netguard` (`net/netip` + IANA special-purpose/transition blocklist + `Proxy: nil`), added `HostContext.TrustRootDir` isolation, fixed subprocess exit-code loss in `internal/execution` & `internal/sandbox/handshake_linux.go` via broadcast `exited chan struct{}`, fixed release workflow SBOM attestation + `govulncheck v1.10.0` + dependency check (`release.yml`), aligned `ci.yml` SHAs & fuzz targets.
- **Assurance Metrics:** `verify.ps1` PASS (`42` packages `-race`, `78.5%` cross-pkg coverage, `govulncheck v1.10.0` Windows & Linux `0` vulns, `gosec=0`, `actionlint=0`), `verify-linux.ps1` PASS (`ALL LINUX KERNEL GATES PASSED`), `9,918,009` Mission 08 fuzz execs (`10` priority targets, `0` crashes), `4/4` isolated Mission 08 mutants killed, `500/500` Linux confined launches (`55ms` mean), Core Go benchmarks measured, `examples/demo/demo.ps1` verified offline, `skills/verify.ps1` (`20/45`), `test-utilities.ps1` (`32/32`), and `D:\Project\Skills` (`2,185` files, `0` mismatches).

---

## Mission 07 Verification Snapshot (Prior)

- **Module Alignment & Build Metadata (`M07-004`, `M07-005`):** Migrated `go.mod`, 153 source/test/doc files, and SBOM coordinates to `github.com/aaryx/kernveil` (`ADR-0021`); added `internal/buildinfo` + `kernveil version --json` & `doctor` release diagnostics (`commit`, `channel`, `build_status`, `module_path`, `build_timestamp`).
- **Deterministic Release Packaging & Reproducibility (`M07-009`..`M07-016`):** Pure-Go stdlib builder (`internal/release`, `cmd/kernveil-release`, `ADR-0022`) producing bit-for-bit identical executables AND `.tar.gz`/`.zip` archives across dual clean builds for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, and `windows/amd64` (`SHA256SUMS_IDENTICAL=True`).
- **Installers, CI Release Workflow & Assurance:** Fail-closed `scripts/install/install.sh` (`#!/bin/sh`) & `scripts/install/install.ps1` verified under positive & fault-injection suites; `.github/workflows/release.yml` SHA-pinned with isolated signing permissions (`cosign`, `actions/attest-build-provenance`, `syft`); `74.9%` aggregate coverage (`42` packages, `0` exclusions), `3,530,911` Mission 07 fuzz execs (`0` crashes), `2/2` release mutants killed (`MUT-07-01`, `MUT-07-02`), `gosec=0`, `actionlint=0`, `govulncheck` clean, `scripts/skills/verify.ps1` (`20` skills, `45` files), and `32/32` utility tests PASS.

---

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

