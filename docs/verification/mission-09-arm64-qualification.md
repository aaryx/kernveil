# KERNVEIL Mission 09 — `linux/arm64` Kernel Confinement Gap & Qualification Plan (`Task 10`)

**Current Posture:** **`UNSUPPORTED — FAIL-CLOSED (`ExitUsageOrConfig = 2`)`** via `//go:build !linux || !amd64` in [unsupported.go](../../internal/sandbox/unsupported.go).  
**Cross-Compilation Status:** **PASS** (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/kernveil` and `go test -c ./internal/sandbox` compile cleanly).  
**Native Hardware Execution:** **NOT TESTED** (`uname -m = x86_64`, no physical ARM64 Linux host or `qemu-aarch64-static` installed).

---

## 1. Exact Architecture Gaps Between `linux/amd64` and `linux/arm64`

Every kernel enforcement file in `internal/sandbox` (`capabilities_linux.go`, `cgroup_linux.go`, `handshake_linux.go`, `landlock_linux.go`, `launcher_linux.go`, `seccomp_linux.go`, `stage2_linux.go`) currently uses `//go:build linux && amd64`. Enabling `linux/arm64` safely requires resolving these exact ABI differences:

| Kernel Subsystem | `linux/amd64` Current Implementation | `linux/arm64` (`aarch64`) Requirement & Measured Finding | Risk If Blindly Enabled Without Testing |
|---|---|---|---|
| **Seccomp BPF Architecture Constant** | `auditArchX8664 = 0xC000003E` (`seccomp_linux.go:21`) | Requires `AUDIT_ARCH_AARCH64` (`0xC00000B7`, 64-bit little-endian ARM64) in `seccomp_data.arch` prologue; otherwise every ARM64 syscall triggers `SECCOMP_RET_KILL_PROCESS`. | 100% immediate `SIGSYS` kill on every launch or wrong-arch bypass. |
| **Seccomp Denylist Syscall Numbers (`deniedSyscallsV1`)** | 43 hardcoded x86_64 numbers (`seccomp_linux.go:52-71`) | Verified directly against Go 1.27.4 `.tools/go/src/syscall/zsysnum_linux_arm64.go`: ARM64 uses unified `asm-generic/unistd.h` numbering that differs completely from x86_64: e.g. `ptrace=117` (not `101`), `bpf=280` (not `321`), `mount=40` (not `165`), `umount2=39`, `pivot_root=41`, `chroot=51`, `unshare=97` (not `272`), `setns=268` (not `308`), `kexec_load=104`, `init_module=105`, `finit_module=273`, `delete_module=106`, `process_vm_readv=270`, `process_vm_writev=271`, `add_key=217`, `request_key=218`, `keyctl=219`, `swapon=224`, `swapoff=225`, `reboot=142`, `sethostname=161`, `setdomainname=162`, `open_by_handle_at=265`, `name_to_handle_at=264`, `perf_event_open=241`, `acct=89`, `quotactl=60`, `nfsservctl=42`, `vhangup=58`. Furthermore `SYS_IOPL` and `SYS_IOPERM` **do not exist on `arm64`** (`MISSING_IN_GO_ARM64`), and newer syscalls (`kexec_file_load`, `userfaultfd`, `io_uring_*`, `open_tree`–`mount_setattr`) absent from Go's frozen `zsysnum_linux_arm64.go` must be verified against target `<asm-generic/unistd.h>` headers before coding. | **CRITICAL:** Using x86_64 syscall numbers on ARM64 blocks benign syscalls (e.g., `101` on arm64 is `nanosleep`!) and leaves `ptrace`/`bpf`/`mount`/`unshare`/`setns` completely unblocked! |
| **32-bit Compat Vector Protection** | `AUDIT_ARCH_X86_64` check blocks x32 / i386 int80 ABI implicitly | On `aarch64` kernels with `CONFIG_COMPAT=y`, BPF `AUDIT_ARCH_AARCH64` check kills `AUDIT_ARCH_ARM` (32-bit EABI) calls (`SECCOMP_RET_KILL_PROCESS`), preventing compat-number bypass. Must verify compat behavior explicitly. | Compat-ABI syscall table bypass if `arch` check is inaccurate. |
| **Landlock LSM Syscalls** | `sysLandlockCreateRuleset = 444`, `AddRule = 445`, `RestrictSelf = 446` (`landlock_linux.go:17-19`) | Unified Linux UAPI numbers (`444`–`446`) across architectures since Linux 5.13, but `pathBeneathAttr` struct padding/alignment (`uint64 allowedAccess` + `int32 parentFD`) on `aarch64` must be verified with `CGO_ENABLED=0` runtime kernel probes. | Failed `landlock_add_rule` (`EINVAL`) or broken confinement. |
| **Rlimits (`RLIMIT_NPROC`)** | `rlimitNPROC = 6` (`stage2_linux.go:269`) | Must confirm `syscall.RLIMIT_NPROC` / resource `6` against target ARM64 kernel ABI (note `Getrlimit`/`Setrlimit` struct parity). | Runtime `setrlimit` error or no process cap. |

---

## 2. Mandatory Qualification Gates Before Enabling `linux/arm64` Confinement

`linux/arm64` MUST remain fail-closed (`ExitUsageOrConfig = 2`) until all 5 gates below execute and pass on real `linux/arm64` hardware or an official `ubuntu-24.04-arm` GitHub Actions ARM64 runner:

1. **Architecture-Split Files:** Refactor `seccomp_linux.go` into `seccomp_linux_amd64.go` + `seccomp_linux_arm64.go` (splitting syscall tables + `AUDIT_ARCH_*` constants cleanly while sharing BPF filter compilation and `landlock`/`handshake`/`launcher` under `//go:build linux && (amd64 || arm64)`).
2. **Real `aarch64` Seccomp Negative Test:** Execute `TestSeccompDeniesDocumentedSyscallInWorkload` on native `linux/arm64` proving `ptrace`, `bpf`, `io_uring_setup`, `unshare`, and `setns` return `EPERM` while normal Go runtime workloads (incl. `nanosleep`, `read`, `write`, `futex`) succeed.
3. **Real `aarch64` Landlock ABI >= 3 + 6 Namespaces Test:** Execute full `TestLaunchEstablishesAttestedBoundary`, `TestNetworkNamespaceHasNoConnectivity`, `TestLinuxConfinedChildCannotReadKeyringOrApprovalCanaries`, and `TestConfinedMCPGateway_EndToEnd` natively on `linux/arm64`.
4. **Sustained Confinement Endurance & `-race`:** Run `-race` + >=500 confined launches on `linux/arm64` with `0` leftover processes.
5. **CI Matrix Expansion:** Add an `ubuntu-24.04-arm` (or equivalent ARM64) required gate in `.github/workflows/ci.yml` before documenting `linux/arm64` as supported in [platform-support.md](../security/platform-support.md).
