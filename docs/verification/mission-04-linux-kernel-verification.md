# Mission 04 Linux Kernel & Cross-Process Confinement Report

**Environment:** `docker-desktop` WSL2 (`Linux 6.6.87.2-microsoft-standard-WSL2 x86_64`), Landlock ABI `3`, seccomp filter mode `0`, user/pid/mount/net/ipc/uts namespaces, `no_new_privs`  
**Verification Gate:** `powershell -NoProfile -File scripts\dev\verify-linux.ps1` -> `ALL LINUX KERNEL GATES PASSED`

## 1. Real Linux Kernel Identity & Keyring Canary Isolation
- `TestLinuxConfinedChildCannotReadKeyringOrApprovalCanaries` (`internal/sandbox/linux_auth_canary_test.go`, `//go:build linux && amd64`): **PASS**
  - Pre-seeded synthetic canaries (`CANARY_PRIVATE_SEED` and `CANARY_REVOCATION_STATE`) with permissive `0644` DAC permissions inside `IdentityDir` and `ApprovalDir` so DAC alone would permit reads.
  - Confirmed `HostContext.WithAuthStores(idDir, appDir)` rejects manual profiles attempting to grant read/write overlap onto `IdentityDir` or `ApprovalDir`.
  - Executed confined `/bin/sh` child under full Landlock + mount namespace + seccomp + dropped UID; verified both `cat` attempts failed inside kernel isolation (`BLOCKED_KEY`, `BLOCKED_APP`) with `0` bytes of canary contents returned.

## 2. Linux Multi-Process Single-Use Approval Contention
- `TestClaimSingleUseCrossProcessOnceOnly` (`internal/approval/approval_test.go` cross-compiled into `.artifacts/linux-bin/approval.test`): **PASS**
  - Verified OS-atomic `O_CREATE|O_EXCL` single-use claim linearizes `10` concurrent Linux OS child processes (`1` winner, `9` `ALREADY_CONSUMED`).

## 3. Confined Installer & MCP Gateway Regression Under Mission 04
- `TestMediator_RealConfinedRunnerOnLinux` & `TestInstaller_RequireApprovalSingleUseAndTechnicalGatesNeverBypassed` (`installer.test`): **PASS**
- `TestModeConfined_EndToEndOnLinux` (`runtimeexec.test`): **PASS**
- `TestConfinedMCPGateway_EndToEnd` (`integration.test`): **PASS**

## 4. Honest Environment Scope
- Bare-metal / conventional distribution Linux execution (`ubuntu-latest`) runs automatically via `.github/workflows/ci.yml` (`linux-kernel-enforcement` job).
- Real upstream `pip` / `npm` confined installs remain `NOT RUN` inside `docker-desktop` WSL2 due to missing Python/Node binaries.
