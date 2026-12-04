# KERNVEIL Mission 07 Closure Report (`v0.7.0-rc.1`)

**Mission:** Secure Software Distribution, Reproducible Builds, Signed Releases, Build Provenance, Installation Infrastructure, Developer Experience & Pre-Release Qualification
**Target Pre-Release:** `v0.7.0-rc.1` (`github.com/aaryx/kernveil`)
**Author / Repository:** `aaryx` (`https://github.com/aaryx/kernveil`)

## 1. Release Readiness Scorecard

| Gate / Workstream | Status | Verified Evidence |
|---|---|---|
| **Module Identity Alignment (`ADR-0021`)** | **PASS** | `go.mod` & 153 files aligned to `github.com/aaryx/kernveil`; `go list -m all` confirms `0` external Go runtime deps; crypto domains untouched. |
| **Build & Version Metadata (`internal/buildinfo`)** | **PASS** | Link-time `-ldflags -X` injection tested via `kernveil version --json` & `doctor --json` (`version`, `commit`, `channel`, `build_status`, `module_path`, optional explicit `build_timestamp`). |
| **Deterministic Pure-Go Packaging (`ADR-0022`)** | **PASS** | `cmd/kernveil-release` & `internal/release` compile & pack all 5 targets (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`). |
| **Bit-for-Bit Clean Build Reproducibility** | **PASS** | Dual clean builds (`b1` vs `b2`) produced `SHA256SUMS_IDENTICAL=True` with byte-for-byte identical binaries & `.tar.gz`/`.zip` archives across all 5 targets. |
| **Cross-Platform Installers & Fault Injection** | **PASS** | POSIX `scripts/install/install.sh` (`#!/bin/sh`) verified on WSL2 Linux `6.6.87.2` & `install.ps1` verified on Windows `amd64`; missing `SHA256SUMS`, tampered archive, non-HTTPS URL, and `--require-signature` without bundle all fail closed; `--uninstall` preserves `.kernveil` user state. |
| **Built Binary & Upgrade Continuity** | **PASS** | Compiled `v0.6.0-sim` -> `v0.7.0-rc.1` upgrade test preserves & verifies `audit.jsonl`, `checkpoint.json`, `evidence`, `snapshots`, `identity`, and fails closed (`exit 2`) on unknown future `schema_version`. |
| **Static Security, Vulns & Workflows** | **PASS** | `gosec=0`, `actionlint=0` (`ci.yml` + `release.yml`), `govulncheck` (`No vulnerabilities found`, Windows `-scan=symbol` & Linux `-scan=package`), tracked-file secret scan `SECRET_HITS=0`. |
| **Coverage, Fuzzing & Security Mutants** | **PASS** | `74.9%` cross-package coverage (`42` packages, `0` excluded); `3,530,911` fuzz execs (`0` crashes on `FuzzParseVersion`, `FuzzParseChecksums`, `FuzzVerifyBundle`); `2/2` release mutants killed (`MUT-07-01`, `MUT-07-02`). |
| **Linux Kernel Gate (`docker-desktop` WSL2)** | **PASS** | `scripts/dev/verify-linux.ps1`: `ALL LINUX KERNEL GATES PASSED` (Namespaces, Landlock ABI 3, seccomp-BPF, delegated cgroups v2, confined MCP). |
| **Workspace Skill Integrity** | **PASS** | `scripts/skills/verify.ps1`: `20` skills, `45` files (`PASS`); `test-utilities.ps1`: `32/32 PASS`; `D:\Project\Skills`: `2,185` files unchanged. |
| **CI Release Pipeline & Publication** | **PASS (PRE-RELEASE PUBLISHED)** | Authorization granted; tag `v0.7.0-rc.1` pushed at `bf4a1bfa8b9625949b2553777041b05fd2f9b0ec`. CI run `47348063935`, rehearsal run `47349295337`, and tag release run `47357715876` passed cleanly. Published [v0.7.0-rc.1](https://github.com/aaryx/kernveil/releases/tag/v0.7.0-rc.1) (`isPrerelease=true`, 11 signed/attested assets); remote `SHA256SUMS` (`ALL_DOWNLOADED_SHA256_OK=True`), `gh attestation verify` (`exit=0` on `windows_amd64.zip`, `linux_amd64.tar.gz`, `SHA256SUMS`), live HTTPS `install.ps1`, and clean `go install github.com/aaryx/kernveil/cmd/kernveil@v0.7.0-rc.1` verified. |

## 2. Explicit Scope & Non-Claims

1. **Runtime vs Release Provenance (`M07-019`):** Official KERNVEIL release verification uses Cosign (`SHA256SUMS.sigstore.json`) and GitHub SLSA Build Provenance (`gh attestation verify`). Runtime third-party verification in `internal/provenance` continues to return `StatusUnsupported` fail-closed on unrooted Fulcio/Rekor bundles without a trusted offline root profile.
2. **Platform Execution Limits:** Native OS runtime checks ran on Windows `amd64` and `docker-desktop` WSL2 (`Linux 6.6.87.2` `linux/amd64`); `linux/arm64`, `darwin/amd64`, and `darwin/arm64` binaries are cross-compiled and SHA-256 verified, with native execution on those hosts marked **NOT RUN**.
3. **Package Managers & OCI Containers (`M07-028`, `M07-029`):** Homebrew, Winget, Scoop, `apt`, `rpm`, and container registries are deferred past `v0.7.0-rc.1`.
4. **Reproducibility Scope Boundary:** Executables, archives, and `SHA256SUMS` are bit-for-bit reproducible; Sigstore/SLSA signature bundles contain ephemeral per-signing OIDC certificates/Rekor timestamps and are therefore unique per signing event.
