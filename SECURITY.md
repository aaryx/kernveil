# Security Policy

## Project Status

**KERNVEIL (`v0.8.0-rc.2` pre-release / Mission 09 hardened branch) is experimental, pre-release security software under active development.** It has **not** undergone an independent third-party security audit (see [docs/security/external-review/README.md](docs/security/external-review/README.md) for reviewer guidance). Signed pre-release archives include `SHA256SUMS`, Sigstore Cosign OIDC bundles, CycloneDX/SPDX source SBOMs, and GitHub SLSA Build Provenance attestations ([docs/user-guides/verify-release.md](docs/user-guides/verify-release.md)).

## Supported Versions

| Version / Branch | Security Support Status |
|---|---|
| `main` (`v0.8.0-rc.2` / Mission 09) | Active development — fixes land on `main`; verify signatures before installing pre-releases |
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
- **Platform Matrix:** Real OS confinement (`CONFINED` mode via Linux namespaces, Landlock ABI >= 3, `no_new_privs`, `seccomp-bpf` including `io_uring`/mount denylists, `FD_CLOEXEC`, rlimits, and optional delegated cgroups v2 limits) is implemented only for `linux/amd64`. Windows and macOS native confinement remain unsupported and fail closed on `CONFINED` requests (`exit 2`). Linux verification ran on WSL2 (`6.6.87.2-microsoft-standard-WSL2`) and GitHub Actions `ubuntu-latest`.
- **MCP Mediation vs OS Confinement:** Unconfined `GATEWAY` mode mediates MCP JSON-RPC traffic (and fails closed `CATALOG_STALE` on `notifications/tools/list_changed`); it does not isolate direct filesystem or network calls made by an unconfined upstream server. Use `--profile` (`CONFINED`) on supported Linux hosts when process isolation is required.
- **Sandbox & Installer Boundaries:** Multi-call binaries (`/bin/sh`, `busybox`) share executable approval across applets; network confinement is namespace-level (while KERNVEIL's own outbound clients bind `internal/netguard` against SSRF/DNS rebinding); delegated cgroups v2 (`memory.max`, `pids.max`, `cpu.max`) require writable controller delegation; real offline `pip install --no-index --require-hashes` (`pip 26.2.1`) and `npm ci --offline --ignore-scripts` (`npm 11.11.0`) pass on Windows and are gated natively in Ubuntu CI.
- **Provenance Bounds:** SLSA v1.x & PEP 740 runtime verification (`internal/provenance`) verifies Fulcio certificates, SCTs, Rekor inclusion proofs, OIDC issuer/SAN/source-repo/workflow bindings, and subject digests against a pinned offline `TrustRootStore` (`sigstore-go`, [ADR-0023](docs/adr/ADR-0023-rooted-sigstore-verification.md)), failing closed when no trusted root is configured (no TOFU auto-download) or when bundles are unsigned/unrooted. Stores initialized with `--updater-pub` enforce `Ed25519ctx` signatures on all subsequent trust-root rotations. Note that **KERNVEIL's own release installers** (`scripts/install/`) enforce `cosign verify-blob` or `gh attestation verify` against pinned `aaryx/kernveil` release workflows by default.
- **Audit Integrity Limits:** Local SHA-256 hash chaining (`audit.jsonl`, Schema v1–v4) uses an exclusive cross-process OS writer lock (`ErrJournalLocked`) and purpose-bound Ed25519ctx checkpoints (`kernveil-checkpoint-v1`). Detecting tail truncation or genesis rewrites still requires retaining checkpoints outside attacker write scope.
- **Filesystem Recovery Scope:** Bounded snapshots and `DomainRecovery` rollback operate strictly via `os.Root` on local regular files and directories inside enrolled workspace roots (excluding `.kernveil-*` metadata directories), require a mandatory pre-dispatch `RECOVERY_APPROVED` audit commit before mutating files, and fail closed (`OUTCOME_UNKNOWN` / `CONFLICT`) on partial faults or concurrent edits. External network calls, remote APIs/MCP state, and symlinks/FIFOs/devices remain non-recoverable.
- **Credential & Approval Custody:** Capability tokens (`kvc-*`) are short-lived, single-use, domain-separated bearer credentials verified against `keyring.json` (not proof-of-possession); private Ed25519 seeds live in owner-only (`0600`) local JSON files without HSM/TPM sealing.
