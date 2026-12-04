# Mission 07 Release & Platform Support Matrix (`M07-011`)

## 1. Official Release Build Matrix (`v0.7.0-rc.1`)

| Target (`GOOS/GOARCH`) | Archive Filename (`<ver>=v0.7.0-rc.1`) | Executable | `GATEWAY` / `MONITOR` / Supply-Chain | `CONFINED` Kernel Mode | Compilation Verification | Runtime Verification Status |
|---|---|---|---|---|---|---|
| `linux/amd64` | `kernveil_v0.7.0-rc.1_linux_amd64.tar.gz` | `kernveil` | Supported | **Primary Supported** (`Landlock ABI >= 3`, 6 namespaces, `seccomp-BPF`, delegated cgroups v2) | Cross-compiled + SHA-256 matched | Verified on WSL2 `Linux 6.6.87.2-microsoft-standard-WSL2` + Ubuntu GitHub Actions |
| `linux/arm64` | `kernveil_v0.7.0-rc.1_linux_arm64.tar.gz` | `kernveil` | Supported (portable) | **Unsupported (Fail Closed `exit 2`)** (`linux && amd64` backend only) | Cross-compiled + SHA-256 matched | Portable build compiled; native ARM64 hardware **NOT RUN** |
| `darwin/amd64` | `kernveil_v0.7.0-rc.1_darwin_amd64.tar.gz` | `kernveil` | Supported (portable) | **Unsupported (Fail Closed `exit 2`)** | Cross-compiled + SHA-256 matched | Portable build compiled; Intel macOS **NOT RUN** |
| `darwin/arm64` | `kernveil_v0.7.0-rc.1_darwin_arm64.tar.gz` | `kernveil` | Supported (portable) | **Unsupported (Fail Closed `exit 2`)** | Cross-compiled + SHA-256 matched | Portable build compiled; Apple Silicon macOS **NOT RUN** |
| `windows/amd64` | `kernveil_v0.7.0-rc.1_windows_amd64.zip` | `kernveil.exe` | Supported (portable) | **Unsupported (Fail Closed `exit 2`)** | Natively compiled + SHA-256 matched | Full Windows unit/race/binary/installer suite **VERIFIED** |

## 2. Explicit Out-of-Scope Targets for `v0.7.0-rc.1`

- `386` (32-bit x86), `arm` (32-bit), `freebsd`, `openbsd`, `netbsd`, `plan9`: **NOT BUILT / UNSUPPORTED**.
- Container images (`Dockerfile` / OCI registry) and OS package managers (Homebrew, Winget, Scoop, `apt`, `rpm`): **NOT PUBLISHED** for `v0.7.0-rc.1` (`M07-028`, `M07-029`).
- Native `windows` or `darwin` kernel confinement: **NOT IMPLEMENTED** — requesting `CONFINED` mode or `--profile` on those platforms always fails closed (`exit 2`, zero silent downgrade to `GATEWAY`/`MONITOR`).
