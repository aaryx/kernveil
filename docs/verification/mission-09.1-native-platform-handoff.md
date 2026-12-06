# KERNVEIL Mission 09.1 — Native Platform Qualification & Cross-Architecture Handoff (`Tasks 12–13`)

Provides a reproducible qualification harness ([qualify-linux.sh](../../scripts/dev/platform-qualification/qualify-linux.sh)) and exact verification runbook for bare-metal Linux distributions, `linux/arm64`, and macOS hosts.

> [!IMPORTANT]
> Only `windows/amd64`, GitHub Actions `ubuntu-latest` (`linux/amd64`), and WSL2 `docker-desktop` (`linux/amd64` kernel `6.6.87.2-microsoft-standard-WSL2`) were executed natively on real hosts in this session. Bare-metal Ubuntu/AppArmor, Debian, Fedora/SELinux, RHEL/Rocky, `linux/arm64`, and macOS hardware runs remain **`NOT TESTED — PENDING EXTERNAL HARDWARE`**.

---

## 1. Platform Support & Build-Tag Matrix (`Verified from Source`)

| Target | `GATEWAY` / `MONITOR` / Supply-Chain / Recovery | `CONFINED` Kernel Sandbox | Source Build Tags & Behavior | Verification Status |
|---|---|---|---|---|
| `linux/amd64` | Full (`CGO_ENABLED=0`) | Implemented (`user/mnt/pid/net/ipc/uts` NS, Landlock ABI `>= 3`, `no_new_privs`, `seccomp-bpf` `AUDIT_ARCH_X86_64`, `FD_CLOEXEC`, `rlimits`, delegated cgroup v2 telemetry) | [`capabilities_linux.go`](../../internal/sandbox/capabilities_linux.go), [`seccomp_linux.go`](../../internal/sandbox/seccomp_linux.go), [`launcher_linux.go`](../../internal/sandbox/launcher_linux.go) compiled with `//go:build linux && amd64` | **PASS** on WSL2 (`6.6.87.2-microsoft-standard-WSL2`, Landlock ABI `3`) & GitHub Actions `ubuntu-latest` (`47617489112`) |
| `linux/arm64` | Builds (`CGO_ENABLED=0`) | **Unsupported — Fail Closed** (`exit 2`, `SANDBOX_UNSUPPORTED_PLATFORM`) | Compiles [`unsupported.go`](../../internal/sandbox/unsupported.go) (`//go:build !linux \|\| !amd64`); `seccomp_linux.go` hardcodes `auditArchX8664 = 0xC000003E` & x86_64 syscall numbers (`101`, `157`, `425`, etc.) | Cross-compile **`PASS`**; native runtime execution **`NOT TESTED`** (no ARM64 Linux host) |
| `windows/amd64` | Full (`-race` verified) | **Unsupported — Fail Closed** (`exit 2`, `SANDBOX_UNSUPPORTED_PLATFORM`) | Compiles `unsupported.go`; `TestUnsupported*` verifies fail-closed refusal without silent downgrade | **PASS** on Windows 11 & CI `windows-latest` |
| `darwin/amd64`, `darwin/arm64` | Cross-compiles (`CGO_ENABLED=0`) | **Unsupported — Fail Closed** (`exit 2`, `SANDBOX_UNSUPPORTED_PLATFORM`) | Compiles `unsupported.go` | Cross-compile **`PASS`**; macOS hardware runtime **`NOT TESTED`** |

---

## 2. Reproducible Qualification Harness (`scripts/dev/platform-qualification/qualify-linux.sh`)

Tested in WSL2 `docker-desktop` (`linux/amd64`, kernel `6.6.87.2-microsoft-standard-WSL2`, Landlock ABI `3`) with cross-compiled `./cmd/kernveil`:

- **Sanitized output:** collects only `os`, `arch`, `kernel_release`, `distro_id`, `distro_version`, numeric `uid`, `wsl_detected`, `userns_sysctl`, `apparmor`, `selinux`, `cgroup_v2_controllers`, and boolean/status fields for `6` live confined probes. Never reads user credentials or home directories.
- **Verified WSL2 probes (`overall_status: PASS`):**
  1. `writable_and_ro_workspace`: `PASS` (read `readonly.txt`, wrote `writable/out.txt`)
  2. `outside_canary_read_denied`: `PASS` (`"confined": true`, non-zero exit, zero canary string leak)
  3. `readonly_workspace_write_denied`: `PASS` (`"confined": true`, non-zero exit, file absent)
  4. `network_namespace_isolated`: `PASS` (`"confined": true`, isolated child `net:[...]` inode != host netns)
  5. `timeout_supervision_enforced`: `PASS` (`"confined": true`, `SANDBOX_TIMEOUT`, `"cleanup_complete": true`)
  6. `audit_hash_chain_verified`: `PASS` (`kernveil audit verify --json` -> `"valid": true`)

> [!NOTE]
> WSL2 finding caught during harness testing: cross-compiled binaries resting on Windows DrvFs mounts lack Linux execute trust across child user namespaces (`permission denied` on `stage 2`). Copying `--kernveil` into `$WORK_DIR/kernveil` with `chmod 0755` resolved DrvFs execution reliably.

---

## 3. Native Linux Distribution Operator Qualification Matrix

External reviewers or maintainers running bare-metal Linux can run:

```sh
sh scripts/dev/platform-qualification/qualify-linux.sh --require-confined --out /tmp/kernveil-platform-report.json
```

| Target Distro / Architecture | Key Kernel / LSM Checkpoints to Verify | Expected Behavior | Status |
|---|---|---|---|
| **Ubuntu 24.04 LTS (`x86_64`)** (bare-metal / AppArmor `apparmor_restrict_unprivileged_userns`) | Check `sysctl kernel.apparmor_restrict_unprivileged_userns`; verify whether unprivileged user namespaces succeed or require AppArmor profile (`sandbox doctor --json`) | Either full `CONFINED` `PASS` or explicit `CONFINED_UNSUPPORTED` fail-closed diagnostic | **`NOT TESTED ON BARE METAL`** (GitHub Actions `ubuntu-latest` kernel gate passes; AppArmor restriction profile differs by Ubuntu host config) |
| **Debian 12 / 13 (`x86_64`)** (`kernel.unprivileged_userns_clone`) | Check `/proc/sys/kernel/unprivileged_userns_clone`; confirm unprivileged `userns` + Landlock `>= 3` | Full `CONFINED` `PASS` when unprivileged userns enabled, else fail-closed | **`NOT TESTED`** (`Debian` WSL vhdx unavailable on this host) |
| **Fedora / RHEL 9 / Rocky 9 (`x86_64`)** (SELinux Enforcing) | Check `/sys/fs/selinux/enforce == 1`, Landlock ABI `>= 3`, and whether SELinux transitions interfere with stage-2 `pivot_root`/Landlock | Full `CONFINED` `PASS` or clean documented SELinux diagnostic | **`NOT TESTED`** |
| **Native `linux/arm64` (Raspberry Pi / AWS Graviton)** | Run `qualify-linux.sh` *without* `--require-confined`; confirm `confined_supported: false` and `unsupported_fail_closed: PASS` (`exit 2`, `SANDBOX_UNSUPPORTED_PLATFORM`) | Clean `GATEWAY`/`MONITOR` build + fail-closed `CONFINED` refusal until native ARM64 backend (`AUDIT_ARCH_AARCH64` + ARM64 syscall table + ARM64 CI validation) is built | **`NOT TESTED ON HARDWARE`** (`CROSS_BUILD_LINUX_ARM64=PASS`) |
| **macOS (`darwin/arm64`, `darwin/amd64`)** | `go test -race -count=1 ./...`; confirm `kernveil sandbox doctor --json` reports `confined_mode_ready: false` and `kernveil run` exits `2` | Clean `GATEWAY` / supply-chain execution; fail-closed `CONFINED` refusal | **`NOT TESTED ON HARDWARE`** (`CROSS_BUILD_DARWIN_*=PASS`) |
