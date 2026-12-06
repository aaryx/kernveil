# KERNVEIL Mission 09.1 — Installation & Demonstration Validation (`Task 09`)

Evaluates all supported installation and quickstart paths against live `v0.8.0-rc.2` release artifacts (`aaryx/kernveil`) and clean local source builds without relying on cached binaries.

## 1. Test Matrix Summary

| Path | Platform | Verifier Path Exercised | Result | Observed Evidence |
|---|---|---|---|---|
| `scripts/install/install.ps1 -Version v0.8.0-rc.2` | Windows 11 (`amd64`) | `gh attestation verify` (`--repo aaryx/kernveil`, `--signer-workflow .../release.yml`, `--source-ref refs/tags/v0.8.0-rc.2`, `--deny-self-hosted-runners`) + `SHA256SUMS` + ZIP path hygiene + `version --json` + `doctor --json` + `-Uninstall` | **PASS** | `feabb427135172188aaa80080629d4b4a1b23779ec1cc8ee6e2ea18c3d5c344c`, exit `0`, commit `a84f3416d5a2184150605265c7585a37c41cc640`, clean uninstall preserving user state |
| `scripts/install/install.ps1` fail-closed negative checks | Windows 11 (`amd64`) | Remote `-UnsafeLocalDevUnauthenticated` rejection + malformed `-Version "bad ver"` rejection | **PASS** | Both rejected cleanly prior to network/extract with explicit errors |
| `scripts/install/install.sh` (remote fail-closed check) | WSL2 `docker-desktop` (`linux/amd64`, BusyBox `sh`, `cosign`/`gh` absent) | Default fail-closed refusal when neither `cosign` nor `gh` is present locally | **PASS** | Exited non-zero refusing unauthenticated install without silent bypass |
| `scripts/install/install.sh --local-dir ... --insecure-local-dev-unauthenticated` | WSL2 `docker-desktop` (`linux/amd64`) after host `gh attestation verify` | `gh attestation verify` on host + `SHA256SUMS` (`0ae0997af...`) + `tar` member/path safety + extracted `version --json` (`confined_supported: true`, `landlock_abi: 3`) + `--uninstall` | **PASS** (note tmpfs bound) | Initially hit `No space left on device` in WSL2 `/` (`/tmp` 127.2 MB rootfs had ~50 MB of prior test artifacts); after cleanup & `TMPDIR=/dev/shm`, full install/verify/uninstall succeeded |
| `go install ./cmd/kernveil` | Windows 11 (`amd64`, isolated temp `GOBIN`) | Local pinned toolchain `.tools/go/bin/go.exe` (`go1.27.4`) | **PASS** | Built binary into temp `GOBIN`; `kernveil version --json` returned `v0.8.0-rc.2-dev` cleanly |
| `examples/demo/demo.ps1` | Windows 11 (`amd64`) | Builds `cmd/kernveil` + `testdata/mockmcp` into temp dir; runs `version --json`, `doctor --json`, `init`, `policy validate`, `tools list -- $mock`, offline Sigstore `provenance root init` + `provenance verify` | **PASS** | `DEMO COMPLETED SUCCESSFULLY (offline)`, clean temp cleanup |
| `examples/demo/demo.sh` | WSL2 `docker-desktop` (`linux/amd64`, POSIX `sh`) | Missing-`go` fail-closed diagnostic (`exit 1` with `KERNVEIL_BIN`/`MOCKMCP_BIN` guidance) + full execution with cross-compiled `linux/amd64` binaries (`doctor --json` shows `landlock_abi: 3`, `seccomp: true`, `namespaces: true`) | **PASS** | Upgraded shebang/scripting from `bash` to portable POSIX `sh` + explicit `KERNVEIL_BIN`/`MOCKMCP_BIN` support and clear missing-`go` diagnostic; `DEMO COMPLETED SUCCESSFULLY (offline)` |
| Native `cosign verify-blob` on Windows/WSL2 | Host Windows + WSL2 | Direct `cosign` CLI invocation | **NOT TESTED ON THIS HOST** (`cosign` binary not installed; host authenticated via `gh attestation verify v2.100.0` + Go library tests in `internal/provenance` & `internal/release`) | Honest gap recorded; CI releases generate `SHA256SUMS.sigstore.json` verified with Cosign in GitHub Actions |
| Native `linux/arm64` & `darwin/*` installers | — | Real ARM64/macOS execution | **NOT TESTED** | No ARM64 Linux or macOS hardware in this environment |

## 2. Diagnostic Improvement Landed in Task 09

- Upgraded [`examples/demo/demo.sh`](../../examples/demo/demo.sh) from `#!/usr/bin/env bash` (`pipefail`) to standard POSIX `#!/bin/sh` with explicit `go`-missing diagnostics (`error: Go toolchain not found in PATH; install Go or set KERNVEIL_BIN and MOCKMCP_BIN`) and support for pre-built `KERNVEIL_BIN`/`MOCKMCP_BIN`, enabling verified execution even in minimal BusyBox/Alpine container or WSL2 environments while preserving default `go build` behavior on developer hosts.
