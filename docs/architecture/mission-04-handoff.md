# Mission 04 Handoff

What exists after Mission 03, what a follow-on mission can rely on, and what it must not assume.

## 1. Ready to build on

- `internal/sandbox` with a strict profile model, canonical digest, capability probes, Landlock and
  seccomp backends, two-phase launch handshake, session records and fail-closed stubs.
- CLI: `sandbox doctor|validate|explain|init`, `run`, `session list|inspect|stop`, plus
  `audit verify` acceptance for the sandbox records.
- Audit outcomes `sandbox_authorized`, `sandbox_dispatched`, `sandbox_exited`, `sandbox_failed`,
  `sandbox_denied` appended to the existing hash-chained journal.
- 25 native-kernel tests on a WSL2 kernel, 5/5 killed mutants, 19 fuzz targets, 100-launch endurance
  run, scripted CLI acceptance with real exit codes.
- Contracts: `docs/security/sandbox-security-contract.md` and the five per-domain contracts.

Entry points: `internal/sandbox/launcher_linux.go` (`Launch`, `Prepare`),
`internal/sandbox/handshake_linux.go` (`runConfined`, `attestBoundary`, `verifyStatusFields`),
`internal/sandbox/profile.go` (`Decode`, `Validate`, `Digest`, `Environment`),
`internal/cli/sandbox.go`.

## 2. Do not assume

- **Native Linux verification.** All kernel evidence is from
  `6.6.87.2-microsoft-standard-WSL2`. A distribution kernel run is still open.
- **Package manager mediation.** No real `pip`/`npm` install has been run inside the boundary; the
  evidenced distro has neither runtime.
- **MCP gateway confinement.** `proxy --profile` was not implemented. The gateway/MCP paths are
  unchanged and unconfined.
- **Applet allowlists.** Authorising a multi-call binary authorises its applets. Any design that
  needs "only these subcommands" requires new mechanism (a wrapper that re-executes the exact
  authorised target, or per-applet copies with distinct paths).
- **`/proc` access.** Not granted; workloads needing `/proc/self` need an explicit, narrow grant and a
  decision about exposing host process metadata.
- **Network policy.** Namespace-only isolation. An "allowlist egress" feature needs a new mechanism
  (Landlock ABI ≥ 6 net rules, nftables in the namespace, or a proxy with no route).
- **cgroup budgets.** rlimits only; no controller policy despite cgroup v2 being available.

## 3. Highest-value next steps

1. **Native Linux evidence**: run the kernel test binary on a distribution kernel (bare metal or a
   VM the user authorises), recording kernel version, LSM stack and ABI.
2. **Real installer mediation**: a Linux image with `pip`/`npm`, a profile granting their runtime
   roots and a writable package prefix, then `pip install`/`npm ci` inside the boundary with denial
   probes for `~/.ssh`, cloud tokens and the network.
3. **Gateway confinement**: extend `proxy` to route tool execution through `Launch`, with the
   profile selected by policy rather than by CLI flag only.
4. **Close mutation gaps**: fault-inject the symlink re-resolution check and the `CLONE_NEWNET`
   removal; add a test that fails when either control is dropped.
5. **Coverage**: the child stage-2 process is not instrumented by `-cover`; a `GOCOVERDIR`-based
   orchestration would raise the measured number for that half of the code.

## 4. Risks to carry forward

- Every new platform claim needs its own kernel evidence; the contracts are written to make an
  unsupported claim visibly wrong.
- The strict profile schema is versioned (`schema_version: 1`); adding controls means a new version
  and a migration story, not silent acceptance.
- WSL2 is convenient but has quirks (9p filesystem, shared kernel with the Windows host); tests that
  pass there still need a distribution-kernel pass before any "verified on Linux" claim broadens.


---

## Mission 03.1 Readiness & Handoff Update (`0.3.1-mission03.1`)

- **Integrated Components Ready for Mission 04:**
  - `internal/runtimeexec`: unified supervised execution engine (`ModeUnconfined` + `ModeConfined`) shared by `gateway`, `installer`, and `cli`.
  - Confined MCP execution (`kernveil proxy --profile`, `kernveil tools list|inspect --profile`): verified end-to-end in `docker-desktop` WSL2 (`TestConfinedMCPGateway_EndToEnd`, live CLI acceptance).
  - Confined installer integration (`kernveil install apply --profile`): verified via `TestMediator_ConfinedSandboxPreflightAndEnforcement` and `TestMediator_RealConfinedRunnerOnLinux`.
  - Hardened profiles & host boundary separation (`HostContext`, full segment checks, `verifyBoundaryEvidence` with `SessionID` binding).
- **Explicit Pre-Mission 04 Environment Carry-Forwards:**
  1. Conventional distribution-kernel Linux runner (`ubuntu-latest` CI gate added in `.github/workflows/ci.yml`).
  2. Real upstream `pip` and `npm` confined execution on a Linux environment with Python/Node ELF binaries installed.
  3. Cgroups v2 resource enforcement, fine-grained network egress policy beyond namespace isolation, and bounded filesystem rollback/recovery.
