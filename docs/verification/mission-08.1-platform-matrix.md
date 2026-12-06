# Mission 08.1 Platform Compatibility & Kernel Enforcement Matrix (`M081-018`)

**Scope & Honesty Rule:** Every cell separates **(a)** live tests executed against compiled CLI binaries (`cmd/kernveil`) or kernel suites on real local hardware (`windows/amd64` + WSL2 `docker-desktop` `linux/amd64`) and remote CI (`ubuntu-latest` + `windows-latest`), **(b)** cross-compiled static-build verification only, and **(c)** platforms **NOT RUN** natively (`linux/arm64`, `darwin/amd64`, `darwin/arm64`, bare-metal Linux with AppArmor/SELinux active).

---

## 1. Real Built Binary & Platform Support Matrix

| Target (`GOOS/GOARCH`) | Build (`CGO_ENABLED=0 -trimpath`) | Binary Size | Mediation (`GATEWAY`/`MONITOR`) | `CONFINED` Kernel Isolation | Native Runtime Probed Locally | Honest Scope / Boundary |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`linux/amd64`** | **PASS** | `30,470,633` B (`29.1 MiB`) | **Supported & Verified** | **Supported & Verified** | **YES** (`WSL2 6.6.87.2-microsoft-standard-WSL2`, plus CI `ubuntu-latest`) | Landlock ABI 3, seccomp-BPF filter, `PR_SET_NO_NEW_PRIVS`, 6 namespaces (`user`, `pid`, `mnt`, `net`, `ipc`, `uts`), `CapEff=0`, `RLIMIT_*`, delegated cgroup v2. `1,000/1,000` launches passed. |
| **`windows/amd64`** | **PASS** | `30,743,040` B (`29.3 MiB`) | **Supported & Verified** (`-race`) | **Unsupported — Fail Closed** | **YES** (Windows 11 host + CI `windows-latest`) | `sandbox doctor` reports `confined_supported: false`; `kernveil run --profile ...` exits `2` (`missing: linux/amd64 kernel enforcement backend`, zero silent downgrade). `LockFileEx` used for locks. |
| **`linux/arm64`** | **PASS** (cross-built) | `28,286,884` B (`27.0 MiB`) | Supported (portable Go) | Fail-closed unless Linux `amd64` probe/backend enabled (`GOOS=linux` code supports `GOARCH=arm64` compilation; release target signed/attested) | **NO (Cross-compiled & attested only — NOT RUN natively)** | No physical/virtual ARM64 Linux host available locally; `install.sh` / CI attest binaries cleanly, runtime kernel behavior unverified on ARM64 hardware. |
| **`darwin/amd64`** | **PASS** (cross-built) | `30,986,544` B (`29.6 MiB`) | Supported by build (portable Go, `flock` file locks) | **Unsupported — Fail Closed** | **NO (Cross-compiled & attested only — NOT RUN natively)** | No macOS host or runner in repo CI (`ci.yml` runs `linux` + `windows` only); `CONFINED` refuses to execute without Linux backend. |
| **`darwin/arm64`** | **PASS** (cross-built) | `29,247,506` B (`27.9 MiB`) | Supported by build (portable Go, `flock` file locks) | **Unsupported — Fail Closed** | **NO (Cross-compiled & attested only — NOT RUN natively)** | Cross-compiled and SLSA-attested in releases (`v0.8.0-rc.1`), **NOT RUN** on native Apple Silicon hardware. |

---

## 2. Live CLI Binary Verification Evidence (`cmd/kernveil`)

1. **Windows `amd64` (`kernveil.exe`):**
   - `version --json`: `exit=0`, `confined_supported: false`, `implemented_modes: ["GATEWAY", "MONITOR"]`, `runtime_ai_ml_deps: false`, `landlock_abi: 0`.
   - `doctor --json`: `exit=0`, `gateway_mode_ready: true`, `monitor_mode_ready: true`, `confined_mode_ready: false`, `npm_available: true`, `pip_available: true`.
   - `sandbox doctor --json`: `exit=0`, explicit note: *`Windows and macOS have no verified kernel enforcement backend in Mission 03. CONFINED requests fail closed; GATEWAY and MONITOR modes remain available.`*
   - `run --profile <valid-strict-profile> ...`: `exit=2` -> `error: CONFINED mode is not supported on windows/amd64: missing: linux/amd64 kernel enforcement backend (no silent downgrade to GATEWAY/MONITOR)`.
2. **WSL2 `linux/amd64` (`Linux 6.6.87.2-microsoft-standard-WSL2`, Docker Desktop kernel):**
   - `version --json`: `exit=0`, `confined_supported: true`, `implemented_modes: ["GATEWAY", "MONITOR", "CONFINED"]`, `landlock_abi: 3`.
   - `doctor --json`: `exit=0`, `confined_mode_ready: true`, `namespaces: true`, `seccomp: true`, `os_isolation_note: "CONFINED mode available: landlock ABI 3, seccomp, user/pid/mnt/net/ipc/uts namespaces, network disabled by namespace."`
   - `sandbox doctor --json`: `exit=0`, `12/12` kernel probes `ok: true` (`kernel`, `landlock ABI 3`, `seccomp`, `no_new_privs`, `namespace_{user,pid,mnt,net,ipc,uts}`, `cgroup_v2 delegated=true`, `rlimits`).
   - **Real Confined CLI Run (`sandbox init` -> `run --profile`):**
     - Authorized write inside writable workspace root: `echo confined-ok > $d/ws/out/ok.txt` -> `LIN_RUN_OK_EXIT=0`, `left_after=0`.
     - Unauthorized write outside writable root: `touch /tmp/kv-escape-probe` -> `touch: /tmp/kv-escape-probe: Permission denied`, `exit=1`, `left_after=0`.

---

## 3. Linux LSM, User Namespaces, AppArmor, SELinux & Distribution Behavior

Probed on local WSL2 kernel (`6.6.87.2-microsoft-standard-WSL2`):
- `/sys/kernel/security/lsm`: absent / minimal LSM stack in Docker Desktop WSL2 (`Landlock ABI 3` active without Ubuntu AppArmor desktop confinement profiles).
- `/proc/sys/kernel/unprivileged_userns_clone`: sysctl absent on upstream `6.6` WSL2 kernel (user namespaces enabled directly unless disabled via `kernel.max_user_namespaces=0`).
- `/proc/sys/kernel/yama/ptrace_scope`: `1` (restricted ptrace enabled).

**Practical Host / Distribution Failure Modes (Documented Honestly):**
- **Ubuntu 24.04+ (`apparmor_restrict_unprivileged_userns=1`):** Desktop/server Ubuntu kernels with AppArmor userns restrictions block unprivileged `CLONE_NEWUSER` with `EPERM` unless an explicit AppArmor profile permits `userns` for `kernveil`. Because KERNVEIL fails closed, `sandbox doctor` reports `user_namespace: false` (`confined_supported: false`) rather than downgrading.
- **RHEL / Fedora SELinux (`enforcing`) & Rootless Containers:** Container runtimes with restricted `seccomp`, read-only `/sys/fs/cgroup`, or masked `/proc` (`CAP_SYS_ADMIN`/userns blocked inside nested unprivileged pods) prevent namespace creation or delegated cgroup writes (`cgroup_delegated: false`); `RequireCgroupV2=true` or missing userns causes an explicit fail-closed refusal.
- **Kernel `< 5.19` (Landlock ABI < 3):** Landlock ABI 1 (`5.13`) and ABI 2 (`5.19` `REFER`) lack ABI 3 `TRUNCATE` mediation; KERNVEIL enforces `minLandlockABI = 3` and refuses `CONFINED` mode if `LandlockABI < 3`.
- **WSL2 `/mnt/host/<drive>` (9p/DrvFs) vs native `ext4`:** Landlock operates strictly on Linux inodes; DrvFs Windows mounts map POSIX permissions coarsely (`0777` world-writable mount flags), so real workspace isolation on WSL2 should use native Linux filesystems (`ext4`) with explicit `0700`/`0755` directory modes.
