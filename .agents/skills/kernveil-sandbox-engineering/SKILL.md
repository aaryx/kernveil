---
name: kernveil-sandbox-engineering
description: "Design and review Linux and WSL2 OS containment for KERNVEIL: namespaces, Landlock ABI probing, seccomp-bpf, cgroups v2, process supervision, FD/env isolation, network namespaces, and WSL2 limitations."
metadata:
  version: "1.1.0"
  domains: "A D F"
---

# kernveil-sandbox-engineering

## Purpose and Scope

Provide concrete Linux and WSL2 operating-system containment engineering guidance across namespaces, Landlock LSM, seccomp-bpf, cgroups v2, process supervision, filesystem/FD/environment hygiene, and network isolation. This skill selects no sandbox launcher library (`go-landlock`, `bubblewrap`, `libseccomp-golang`, `runc`) before Mission 00.

## Activation Triggers

Use when:
- Designing, implementing, or reviewing OS-level process, filesystem, network, or resource containment on Linux or WSL2.
- Probing kernel isolation capabilities, handling unsupported-kernel fallbacks fail-closed, or auditing sandbox escape vectors.

Do not use alone for:
- Go userspace `os/exec` / `os.Root` / HTTP client hardening without kernel primitives (pair with `kernveil-go-security`).
- Bounded post-session filesystem recovery (pair with `kernveil-rollback-safety`).

## Engineering Guidance

### 1. Kernel Capability Probing and Fail-Closed Policy
- **Probe live kernel syscalls and ABIs, never infer support from `uname -r` or WSL labels alone.** Probe:
  - User namespace creation (`CLONE_NEWUSER` / `kernel.unprivileged_userns_clone` / AppArmor userns restriction).
  - Landlock ABI version via `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
  - seccomp filter support (`prctl(PR_GET_SECCOMP)` / `SECCOMP_SET_MODE_FILTER`).
  - cgroups v2 mount (`cgroup2` at `/sys/fs/cgroup`) and delegated writable controllers (`cgroup.controllers`, `cgroup.subtree_control`).
- **Publish an explicit capability matrix** per host environment. If a **mandatory** isolation primitive is unavailable, reject execution fail-closed. Any degraded/advisory mode must be explicitly requested by policy/user and clearly labeled as non-enforced.

### 2. Distinct Kernel Primitives and What Each Actually Covers
- **Linux Namespaces (isolated resource views):**
  - `CLONE_NEWUSER`: unprivileged UID/GID mapping (write `deny` to `/proc/self/setgroups` before `gid_map`); drop all capabilities (`CAP_*`) after setup.
  - `CLONE_NEWNS` (mount): mark mounts `MS_PRIVATE` (avoid propagation back to host!), use `pivot_root` (prefer over `chroot` which is escapable), mount read-only bind mounts (`MS_RDONLY|MS_NOSUID|MS_NODEV`), mask sensitive `/proc` paths (`/proc/kcore`, `/proc/sysrq-trigger`, `/proc/timer_list`, `/proc/keys`, `/proc/acpi`) and avoid exposing host `/proc/self/fd` or host mounts.
  - `CLONE_NEWPID`: isolate PID view; ensure PID 1 inside namespace reaps zombies and forwards signals cleanly.
  - `CLONE_NEWNET`: isolate network stack (loopback only, no host routes/interfaces/raw sockets); note `AF_UNIX` filesystem sockets depend on mount/FS isolation and **abstract Unix domain sockets** are scoped by the network namespace (and Landlock v6 where supported).
  - `CLONE_NEWIPC` / `CLONE_NEWUTS` / `CLONE_NEWCGROUP`: isolate SysV IPC/POSIX mqueues, hostname, and cgroup view.
- **Landlock LSM (unprivileged filesystem & network access control):**
  - Always set `PR_SET_NO_NEW_PRIVS` before `landlock_restrict_self`.
  - **Account for ABI version differences explicitly:** ABI v1 (basic FS read/write/exec), v2 (`LANDLOCK_ACCESS_FS_REFER` cross-dir rename/link), v3 (`LANDLOCK_ACCESS_FS_TRUNCATE`), v4 (`LANDLOCK_ACCESS_NET_BIND_TCP` / `CONNECT_TCP`), v5 (`IOCTL_DEV`), v6 (IPC scoping: abstract Unix sockets & signals). Best-effort downgrading must NEVER silently drop a mandatory restriction!
  - **Pre-existing open file descriptors bypass Landlock open-time checks** — close all unneeded FDs *before* `exec` and before relying on Landlock!
- **seccomp-bpf (syscall filtering):**
  - **Mandatory architecture check first:** verify `AUDIT_ARCH_*` (e.g., `AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`) in BPF prologue so a 64-bit process cannot invoke 32-bit/x32 compat syscalls with different syscall numbers!
  - Require `PR_SET_NO_NEW_PRIVS`; use `SECCOMP_RET_KILL_PROCESS` (not `KILL_THREAD`!) or explicit `SECCOMP_RET_ERRNO(EPERM)` per policy.
  - Block dangerous escape/bypass syscalls unless explicitly needed: `ptrace`, `process_vm_readv`/`writev`, `bpf`, `io_uring_setup` (bypasses syscall interposition!), `userfaultfd`, `keyctl`, `mount`, `umount2`, `unshare`, `setns`, `kexec_load`, `init_module`, `perf_event_open`, `open_by_handle_at`.
  - **Classic seccomp-bpf cannot safely inspect user-memory pointers (pathnames, sockaddr)** due to multi-threaded pointer TOCTOU; never treat seccomp as a pathname sandbox.
- **cgroups v2 (resource containment & process-tree kill):**
  - Enforce `pids.max` (anti-fork-bomb), `memory.max` + `memory.swap.max=0`, `cpu.max`, and use `cgroup.kill` (kernel 5.14+) where available to atomically kill every descendant, including daemonized grandchildren.

### 3. Process Supervision, FD/Environment Hygiene, and Go Runtime Caveats
- **Never run arbitrary Go code between `fork` and `exec`:** Go's multi-threaded runtime cannot safely execute Go allocations/locks after `fork`. Use Go's `syscall.SysProcAttr` or a separately reviewed, minimal, re-exec helper binary (`reexec` pattern) that applies Landlock/seccomp/namespaces *before* `execve` of untrusted code.
- **Beware `PR_SET_PDEATHSIG` in Go:** Linux delivers `PDEATHSIG` when the *spawning OS thread* exits, not necessarily the Go parent process! If used, lock the spawning goroutine to an OS thread (`runtime.LockOSThread()`) for the child's lifetime or supervise via PID namespace / cgroup / pipe-EOF sentinel.
- **Close inherited FDs:** mark all parent FDs `O_CLOEXEC` and in any re-exec helper close every FD > 2 (`close_range(3, ~0U, 0)` or `/proc/self/fd` sweep) before `execve`, preventing inherited socket/file/pipe leaks.
- **Environment & CWD isolation:** scrub environment to an explicit allowlist, set explicit CWD inside the allowed root, reset `umask`, and enforce wall-clock timeout + escalation (`SIGTERM` -> grace deadline -> `SIGKILL` to process group / `cgroup.kill`) + mandatory wait/reaping.

### 4. Filesystem Path, Symlink, and Race Safety
- Lexical string checks (`filepath.Clean`, `strings.HasPrefix`, `EvalSymlinks` followed by `open`) are **advisory only** and vulnerable to TOCTOU symlink/rename swaps.
- Enforce containment via kernel primitives (mount namespace + Landlock) plus retained directory FDs (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`, or Go `os.Root`). Explicitly account for hardlinks, cross-directory renames, `/proc/self/fd` magic links, FIFOs, and device nodes.

### 5. Network Isolation
- HTTP proxy filtering alone does **not** contain subprocess egress (direct TCP/UDP, raw sockets, DNS tunneling, IPv6, inherited sockets, abstract Unix sockets all bypass `HTTP_PROXY`).
- True network containment requires `CLONE_NEWNET` (no host interface/routes) or kernel-enforced firewall/Landlock TCP + blocked raw/UDP sockets, routing authorized egress only through a mediated gateway socket/proxy.

### 6. WSL2-Specific Limitations
- WSL2 runs a Microsoft-maintained Linux kernel inside a lightweight VM; verify actual live support for:
  - Landlock ABI version (varies by WSL2 kernel build; older WSL2 kernels lacked Landlock or newer ABI versions).
  - Unprivileged cgroups v2 delegation (requires systemd/delegated subtree; may be unavailable in non-systemd WSL2).
  - **`/mnt/c` (DrvFs / 9P) mount hazards:** lacks strict Linux inode/permission/symlink/atomic-rename semantics and degrades I/O and locking; keep sandbox roots and storage on native Linux ext4 inside the WSL2 VHDX or explicitly fail closed/warn when operating on DrvFs.
  - Windows interop (`binfmt_misc` / `WSLInterop`): an isolated Linux process inside WSL2 can invoke Windows `.exe` binaries (`powershell.exe`, `cmd.exe`) through `/proc/sys/fs/binfmt_misc/WSLInterop` and `WSL_INTEROP` socket **unless** `WSL_INTEROP` is scrubbed, `/mnt/c` is unmounted/blocked, and interop exec is prevented!

## Security Invariants

- Never claim OS containment based solely on userspace string/path/env checks or cross-compilation.
- Unavailable mandatory kernel controls fail closed; never silently downgrade to uncontained execution.
- Establish all kernel restrictions *before* transferring execution to untrusted code.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Omitting `AUDIT_ARCH_*` check in seccomp-bpf | Process invokes 32-bit compat syscall with different numbers to bypass filter | Validate `seccomp_data.arch` first and kill on mismatch |
| Relying on `PR_SET_PDEATHSIG` from unlocked Go goroutine | Go runtime parks/exits the spawning M thread, spuriously killing child | Use `runtime.LockOSThread()`, PID namespace, or supervisor pipe EOF |
| Forgetting `WSLInterop` / `WSL_INTEROP` in WSL2 sandbox | Sandboxed Linux process escapes to Windows host via `.exe` interop | Scrub `WSL_INTEROP`, isolate mount namespace without `/mnt/*`, block interop |
| Leaving an open dir/socket FD across `execve` | Landlock does not revoke already-open FDs; child accesses host files/sockets | Enforce `O_CLOEXEC` + `close_range(3, ~0U, 0)` before `execve` |
| Allowing `io_uring_setup` in seccomp filter | Submits I/O syscalls via ring buffer invisible to seccomp | Block `io_uring_*` syscalls |
| Calling `EvalSymlinks` then `os.Open` as "sandbox" | Attacker swaps symlink between check and open (TOCTOU) | Use mount namespace + Landlock + `openat2`/`os.Root` |

## Required Verification Procedures

Execute real-kernel positive AND negative probes on each supported environment (native Linux and WSL2):
1. Record kernel version, Landlock ABI, seccomp status, userns status, cgroup v2 delegation, and filesystem type.
2. Negative probes: read outside allowed root, symlink swap race, hardlink escape, `rename` across boundaries, inherited FD probe, `io_uring`/blocked syscall attempt, fork-bomb (`pids.max`), memory exhaustion, direct TCP/UDP/DNS egress outside proxy, WSL2 `.exe` interop escape, supervisor death reaping.
3. Missing-feature test: verify mandatory mode fails closed when a required kernel primitive is unavailable.
4. Mocks and cross-compilation are explicitly NOT isolation evidence.

## Explicit Limitations

- Userspace sandboxes defend against untrusted processes under the host kernel; they do NOT defend against host `root` compromise, kernel 0-days, or hardware side channels.
- Windows native (non-WSL2) lacks Linux namespaces/Landlock/seccomp/cgroups; do not claim Linux containment semantics on native Windows.

## Authoritative References

- [Linux Kernel Landlock Documentation](https://docs.kernel.org/userspace-api/landlock.html)
- [Linux Kernel Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Linux Kernel Control Group v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [opencontainers/runtime-spec](https://github.com/opencontainers/runtime-spec)
- [opencontainers/runc](https://github.com/opencontainers/runc)
- [landlock-lsm/go-landlock](https://github.com/landlock-lsm/go-landlock)
- [seccomp/libseccomp-golang](https://github.com/seccomp/libseccomp-golang)
- [containers/bubblewrap](https://github.com/containers/bubblewrap)

## Acceptance Criteria

- Capability matrix is probed live and published for every supported Linux/WSL2 environment.
- Mandatory containment failures fail closed; real-kernel negative probes demonstrate observed denial for every claimed boundary.
- WSL2 interop and DrvFs caveats are explicitly tested and documented.
