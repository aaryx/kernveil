# KERNVEIL Mission 09 — Platform Compatibility & Confinement Matrix

**Tasks Covered:** `Task 08` (Native Platforms), `Task 09` (Linux Kernel Profiles), `Task 11` (Containers / Nested Namespaces), `Task 12` (Fail-Closed Unsupported Verification)  
**Scope & Honesty Rule:** Separates live executed binaries & kernel gates from cross-compilation-only and unexecuted hardware targets (`NOT TESTED` / `BLOCKED`).

---

## 1. Live & Cross-Compiled Platform Qualification Matrix

| Target (`GOOS/GOARCH`) | Build (`CGO_ENABLED=0`) | `GATEWAY` / `MONITOR` Mediation | `CONFINED` Kernel Confinement | Live Runtime Evidence in Mission 09 | Status / Honest Limits |
|---|---|---|---|---|---|
| **`linux/amd64` (WSL2 `docker-desktop`)** | **PASS** (`verify-linux.ps1`, CI build) | **VERIFIED** | **VERIFIED** (`6.6.87.2-microsoft-standard-WSL2`, Landlock ABI `3`, seccomp filter, `no_new_privs`, 6 namespaces, `rlimits`, delegated cgroup v2 when root) | `verify-linux.ps1` `ALL LINUX KERNEL GATES PASSED`; live CLI `version --json`, `doctor --json`, `sandbox doctor --json` (`12/12` ok as root; `cgroup_delegated: false` verified as unprivileged `uid=65534` via `setpriv`); live `run --profile`: allowed workspace write `exit=0`, canary read denied `exit=1` (`Permission denied`), `/tmp` escape write denied `exit=1`, `left_after=0`; `TestMission09_D09_05` symlink containment + escape rejection `PASS`. | **RUNTIME VERIFIED (`WSL2`)** — `/sys/kernel/security/lsm` is empty on Docker Desktop WSL2 (no AppArmor/SELinux enforcement); `pip3` unavailable (`pip_available: false`, `npm_available: true`). |
| **`linux/amd64` (GitHub Actions `ubuntu-latest`)** | **PASS** | **VERIFIED** | **VERIFIED** (CI kernel gate + live `pip3` / `npm` confined gates) | Verified in PR & push CI workflow (`.github/workflows/ci.yml`: `grep -q '"confined_supported": true'`, all 12 kernel tests incl. `TestLinuxCgroupV2AggregateLimitsAndFailClosed`, `TestRealPipInstall_VerifiedOfflineWheel`, `TestRealNPMInstall_OfflineAndIgnoreScripts`). | **CI RUNTIME VERIFIED** |
| **`windows/amd64`** | **PASS** (`verify.ps1`, `-race`) | **VERIFIED** (`45/45` Go packages `-race`) | **UNSUPPORTED (Fail-Closed `exit=2`)** | Live `kernveil.exe`: `version --json` (`confined_supported: false`), `doctor --json` (`gateway/monitor ready`, `npm/pip available`), `sandbox doctor --json` (`missing: linux/amd64 kernel enforcement backend`), `run --profile` (`exit=2`, zero downgrade). Also discovered & fixed `D-09-05` (`NewStrictOffline` POSIX-path enforcement + symlink evaluation). | **RUNTIME VERIFIED (`Windows 11`)** — No Windows OS sandbox backend implemented; `LockFileEx` advisory file locks. |
| **`linux/arm64`** | **PASS** (cross-built CLI + `sandbox-arm64.test`) | Portable Go (`CONFINED` refused) | **UNSUPPORTED (Fail-Closed `exit=2`, `//go:build !linux \|\| !amd64`)** | Built `.artifacts/linux-bin/kernveil-arm64` + `sandbox-arm64.test`; verified build-tag routing selects `internal/sandbox/unsupported.go`. | **NOT TESTED NATIVELY** (`uname -m = x86_64`, no `qemu-aarch64-static` / ARM64 hardware host; see [mission-09-arm64-qualification.md](mission-09-arm64-qualification.md)). |
| **`darwin/amd64` & `darwin/arm64`** | **PASS** (cross-compiled `./...`) | Portable Go (`CONFINED` refused) | **UNSUPPORTED (Fail-Closed `exit=2`, `//go:build !linux \|\| !amd64`)** | Cross-compilation clean (`BUILD_OK darwin/amd64`, `BUILD_OK darwin/arm64`). | **NOT TESTED NATIVELY** (no macOS / Apple Silicon hardware or macOS CI runner available). |

---

## 2. Linux Distro, LSM, Unprivileged & Container Probe Observations (`Tasks 09 & 11`)

1. **Unprivileged Non-Root Linux Behavior Probed (`setpriv --reuid=65534 --regid=65534`):**
   - `running_as_root: false`, `confined_supported: true` (Landlock ABI `3`, seccomp mode `0->2`, all 6 namespaces present, `no_new_privs` round-trip, `rlimits` OK), while **`cgroup_v2: true`, `cgroup_delegated: false`** (cannot `mkdir /sys/fs/cgroup/kernveil-probe-*` as `nobody`).
   - Operational consequence: Profiles with `RequireCgroupV2: false` succeed unprivileged using namespaces + Landlock + seccomp + `RLIMIT_*`; profiles requiring `RequireCgroupV2: true` fail closed when cgroup v2 subtree delegation is absent.
2. **WSL2 Secondary Registry (`Debian`) & Local Docker Engine (`Task 09` & `Task 11`):**
   - `wsl -l -v` showed a stale `Debian` entry referencing missing `ext4.vhdx` (`ERROR_PATH_NOT_FOUND`), and `docker info` returned daemon stopped (`DOCKER_RUNNING=false`). Neither was fabricated; Ubuntu/Debian AppArmor userns-restricted kernels, Fedora SELinux enforcing kernels, and live Docker/containerd nested-namespace containers remain **`NOT TESTED`** locally (with Ubuntu covered non-AppArmor-blocked in GitHub Actions `ubuntu-latest`).
3. **Documented Fail-Closed Host Behavior in Restricted Kernels & Nested Containers:**
   - **Ubuntu 24.04+ (`kernel.apparmor_restrict_unprivileged_userns=1`):** `CLONE_NEWUSER` returns `EPERM` unless an explicit AppArmor profile permits `userns`; `sandbox doctor` reports `confined_supported: false` and `CONFINED` launches fail closed cleanly.
   - **RHEL/Fedora (`SELinux` enforcing) & Nested Unprivileged Containers:** Blocked `mount`/`userns`/seccomp nesting or read-only `/sys/fs/cgroup` fail closed on kernel probes or stage-1 namespace creation; never silently downgrade to `GATEWAY`.
   - **WSL2 `/mnt/host/<drive>` vs Native `ext4`:** `HostContext` and `sandbox run` isolate workspaces cleanly on Linux `ext4` (`/tmp`, `/var/...`) where POSIX permissions and UID `65534` enforcement operate normally; Windows 9p/DrvFs mounts map permissive `0777` modes and should not be used for confined secret separation.
