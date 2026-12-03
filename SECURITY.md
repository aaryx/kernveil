# Security Policy

## Project Status

**KERNVEIL (`0.5.0-mission05`) is experimental, pre-release security software under active development.** It has **not** undergone an independent third-party security audit and is **not** recommended as a sole production security boundary yet.

## Supported Versions

| Version / Branch | Security Support Status |
|---|---|
| `main` (`0.5.0-mission05`) | Active development — fixes landed on `main` |
| Older pre-release milestones | Unsupported |

## Reporting a Vulnerability

Do **not** open public GitHub issues, discussions, or pull requests for suspected security vulnerabilities in KERNVEIL (including policy bypasses, MCP gateway escapes, supply-chain gatekeeper bypasses, sandbox escapes, or audit integrity flaws).

Report suspected vulnerabilities privately:
- **Preferred channel:** Use **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability` at `https://github.com/aaryx/kernveil/security/advisories`) when enabled on the repository.
- If Private Vulnerability Reporting is unavailable, open a minimal issue asking to coordinate a private channel **without** posting exploit details, payloads, or PoC code publicly.

Please include in a private report:
1. Affected component, command/subcommand, and exact commit SHA or version (`kernveil version`).
2. Target platform, OS, and kernel version (including `kernveil sandbox doctor --json` output for Linux/WSL2 confinement issues).
3. Required preconditions and assumed trust boundary.
4. Minimal reproducible proof of concept using synthetic/benign data only (never submit live credentials or third-party sensitive data).

Reports are reviewed best-effort by the maintainer without fixed SLA response guarantees during pre-release development.

## Scope & Known Security Limitations

Users and reviewers should treat the following boundaries as explicit design limits, not hidden guarantees:

- **Host & Kernel Trust Assumption:** KERNVEIL does not protect against a compromised Linux kernel, host `root`/administrator adversary, hypervisor escape, or physical/side-channel attacks.
- **Platform Matrix:** Real OS confinement (`CONFINED` mode via Linux namespaces, Landlock ABI >= 3, `no_new_privs`, `seccomp-bpf`, and rlimits) is implemented only for `linux/amd64`. Windows and macOS native confinement remain unsupported and fail closed on `CONFINED` requests (`exit 2`). Linux verification so far ran on WSL2 (`6.6.87.2-microsoft-standard-WSL2`); bare-metal distribution Linux verification is pending CI/runner validation.
- **MCP Mediation vs OS Confinement:** Unconfined `GATEWAY` mode mediates MCP JSON-RPC traffic only; it does not isolate direct filesystem or network calls made by an unconfined upstream server. Use `--profile` (`CONFINED`) on supported Linux hosts when process isolation is required.
- **Sandbox & Installer Boundaries:** Multi-call binaries (`/bin/sh`, `busybox`) share executable approval across applets; network confinement is namespace-level (no fine-grained IP/domain firewall); cgroups v2 quotas are not yet enforced; only explicit `kernveil install apply` (`npm_ci_lockfile` / `pip_install_hashes`) is mediated. Real upstream `pip` and `npm` execution under confinement has not yet been run end-to-end.
- **Audit Integrity Limits:** Local SHA-256 hash chaining (`audit.jsonl`, Schema v1–v4) uses an exclusive cross-process OS writer lock (`ErrJournalLocked`) and purpose-bound Ed25519ctx checkpoints (`kernveil-checkpoint-v1`). Detecting tail truncation or genesis rewrites still requires retaining checkpoints outside attacker write scope.
- **Filesystem Recovery Scope:** Bounded snapshots and `DomainRecovery` rollback operate strictly via `os.Root` on local regular files and directories inside enrolled workspace roots. External network calls, remote APIs/MCP state, symlinks/FIFOs/devices, and concurrent external user edits are non-recoverable or fail closed (`CONFLICT` / `MANUAL_INTERVENTION_REQUIRED`).
- **Credential & Approval Custody:** Capability tokens (`kvc-*`) are short-lived, single-use, domain-separated bearer credentials verified against `keyring.json` (not proof-of-possession); private Ed25519 seeds live in owner-only (`0600`) local JSON files without HSM/TPM sealing.
