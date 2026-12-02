# Linux Runtime Capabilities (measured)

All values below were measured by KERNVEIL's own probes (`kernveil sandbox doctor`) and by
throwaway experiments, not read from documentation. Host: Windows 11 + WSL2
`docker-desktop` distro, kernel `6.6.87.2-microsoft-standard-WSL2`, `x86_64`, running as root.
Native bare-metal Linux was not available and is therefore NOT measured.

## 1. Kernel feature matrix

| Feature | Result | How it was measured |
| --- | --- | --- |
| Landlock ABI | **3** | `landlock_create_ruleset(NULL,0,VERSION)` returned 3 |
| Landlock filesystem rules | available | ruleset with path-beneath rules created and restricted |
| Landlock network rights | not available | ABI 3 has no `ACCESS_NET_*`; no network rights handled |
| seccomp filter mode | available, filter enforced | `Seccomp=2` in `/proc/self/status` after install |
| `no_new_privs` | available | `prctl(PR_SET_NO_NEW_PRIVS)` then `NoNewPrivs=1` |
| user namespace | available | `unshare -U` succeeded |
| pid namespace | available | `CLONE_NEWPID`, workload becomes namespace init |
| mount namespace | available | `CLONE_NEWNS` |
| network namespace | available | `CLONE_NEWNET`, only `lo`, left down |
| ipc namespace | available | `CLONE_NEWIPC` |
| uts namespace | available | `CLONE_NEWUTS` |
| cgroup v2 | mounted, `nsdelegate`, delegated | `/sys/fs/cgroup/cgroup.controllers`, `cgroup.subtree_control` |
| `/proc/self/status` fields | `CapEff`, `NoNewPrivs`, `Seccomp`, `NSpid` | read in the child |

The distro reports `wsl: true` and `distro: Docker Desktop`; every confinement claim in this
repository is scoped to that kernel. A WSL2 kernel is a real Linux kernel, but it is not the same
target as a distribution kernel with its own LSM configuration, so "verified on WSL2" and "verified
on native Linux" are different claims and are never merged here.

## 2. Landlock behaviour that shaped the design

These were established by direct experiment on the host kernel:

1. **Directory `EXECUTE` alone is not enough.** Granting `EXECUTE` on `/bin` while denying everything
   else makes exec of `/bin/busybox` fail with `EACCES`, because traversal needs `EXECUTE` on `/` and
   every intermediate directory. Adding a rule `{"/", EXECUTE}` makes it succeed. The backend grants
   `EXECUTE` on `/` and on ancestors of authorised executables only.
2. **`READ_DIR` on `/` does not imply traversal.** `{"/", READ_DIR}` plus an exec-only `/bin` rule
   still denies exec; the two rights are independent.
3. **File-level rules reject directory-only rights.** A file rule carrying `READ_DIR` or `TRUNCATE`
   returns `EINVAL`; file grants use `READ_FILE`/`WRITE_FILE`/`EXECUTE` only.
4. **9p shares behave normally.** Rules apply to `/mnt/host/d` (the Windows drive through 9p):
   unauthorised reads return `EACCES`, writes outside granted roots are denied, `readdir` of `/` is
   denied. This matters because the repository lives on that share.
5. **A rule for a missing path fails closed.** `open_rule_path` on `/lib64` (absent in this distro)
   aborts the launch. Generated profiles only reference paths that exist; fixtures filter them.

## 3. Isolation measured from inside the boundary

- Allowed read of a workspace file and write into a granted writable root succeed.
- A sentinel file outside every granted root is unreadable (`EACCES`), and no content leaks into a
  workload-written file.
- Writing into the workspace but outside the writable root is denied; no file appears on the host.
- The audit journal is unreadable and unwritable from inside (`read` and `>>` both fail).
- `/proc/1/comm` is unreadable inside, because `/proc` is not granted (a host `/proc` would expose
  unrelated processes).
- A Go workload calling `ptrace(PTRACE_ATTACH, 0, …)` observes `EPERM` from the seccomp filter.
- A TCP connect attempt to a host listener on `127.0.0.1` never reaches the listener, and the
  workload shares no network namespace with the supervisor.
- `KERNVEIL_TEST_CANARY` and `SSH_AUTH_SOCK` from the host environment are absent inside; a pinned
  `PATH` overrides the host `PATH`.
- A 1 MiB `RLIMIT_FSIZE` truncates an oversized write.

## 4. What the host cannot provide here

| Item | Status | Reason |
| --- | --- | --- |
| Real `pip` / `npm` confined execution | NOT RUN | distro has no Python or Node; host npm resolves through a Windows path |
| Native bare-metal Linux verification | NOT RUN | only the WSL2 kernel is available on this machine |
| cgroup-based memory/CPU accounting | NOT IMPLEMENTED | cgroup v2 is present and delegated, but no controller policy is applied; rlimits are used instead |
| Landlock network policy | NOT APPLICABLE | ABI 3 has no network rights; namespaces provide isolation |
| Dedicated VM / distro for evidence | NOT RUN | would modify the user's environment; not authorised |


---

## Mission 03.1 Environment Re-Verification (`0.3.1-mission03.1`)

- **Re-verified kernel:** `Linux 6.6.87.2-microsoft-standard-WSL2 x86_64` (`docker-desktop`), Landlock ABI `3`, 6 active namespaces, UID `65534` (`nobody`).
- **Workspace tmpfs cleanup & endurance:** Stale Mission 03 `/tmp` files cleared (`26.3 MB` -> `43.6 MB` free, settling at `43.5 MB` free before and after 1,000 sequential `TestEndurance_ConfinedLaunches` runs).
- **`sandbox-cov.test` resolved (`D-03-04`):** Routing `TMPDIR`/`GOCOVERDIR` for helper child processes to a writable subdir only when `testing.CoverMode() != ""` raised Linux `sandbox` coverage to `55.5%` with zero excluded tests.
- **Toolchain gaps confirmed:** Neither Python/`pip` nor native Linux Node/`npm` exists inside `docker-desktop`; real upstream installer testing remains `NOT RUN`.
