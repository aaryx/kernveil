# Environment Capabilities (Mission 00 Baseline)

**Inspected:** 2026-11-29T21:01+05:30  
**Workspace:** `D:\Project\KERNVEIL`

## Summary

This host is **Windows 11 Home Single Language** (`10.0.26300.0`, x64) with Python `3.14.3`, Git `2.53.0.windows.3`, Windows PowerShell `5.1`, and Codex CLI `0.172.0` available. **Go, WSL2 Linux runtime, Docker Engine, and external Go security/lint tools are unavailable on this host** and were not installed per Mission 00 constraints ("Do not automatically install system packages, request administrator privileges, modify global configuration, enable WSL2, or change host security settings").

## Verified Host & Tooling Inventory

| Component | Status | Observed Details |
|---|---|---|
| **Operating System** | Available | Microsoft Windows 11 Home Single Language (`Microsoft Windows NT 10.0.26300.0`, 64-bit) |
| **Memory** | Available | ~7.34 GiB total (`7,698,540` KiB), ~1.46 GiB free (`1,526,664` KiB) at inspection |
| **Disk Space** | Available | `D:` ~198.2 GiB free (`212,773,109,760` bytes); `C:` ~33.4 GiB free (`35,867,398,144` bytes) |
| **Git** | Available | `C:\Program Files\Git\cmd\git.exe` (`git version 2.53.0.windows.3`); local repo initialized (`main`, zero remotes) |
| **PowerShell** | Available | Windows PowerShell (`powershell.exe` 5.1); `pwsh` (PowerShell 7) `NOT FOUND` |
| **Python** | Available | `C:\Python314\python.exe` (`Python 3.14.3`) |
| **Codex CLI** | Available | `codex-cli 0.172.0` |
| **Go Toolchain (`go`)** | **NOT FOUND** | Checked `PATH`, `C:\Program Files\Go`, `C:\Go`, `%USERPROFILE%\go`, `%LOCALAPPDATA%\Programs\Go`, `D:\Go`, `choco list`, `winget list`. Official stable releases verified online via `go.dev/dl/?mode=json`: `go1.27.4` and `go1.26.11` |
| **C Compilers (`gcc`/`clang`/`cl` on PATH)** | **NOT FOUND** | Visual Studio 2026 Build Tools (`118.4.2`) listed in Chocolatey, not exposed on `PATH`; `gcc`/`clang`/`make` absent |
| **WSL2** | **UNAVAILABLE** | `wsl --status` reports WSL2 default; `wsl -l -v` lists `docker-desktop` (Stopped) and `Debian` (Stopped). Running `wsl -d Debian` fails with `Wsl/Service/CreateInstance/MountDisk/HCS/ERROR_PATH_NOT_FOUND` (`D:\Project\devsecops-security-pipeline\.tools\wsl\ext4.vhdx` missing) |
| **Docker** | **UNAVAILABLE** | `Docker version 29.8.0` CLI present, daemon stopped (`open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`) |
| **Go Security & Lint Tools** | **NOT FOUND** | `golangci-lint`, `gosec`, `govulncheck`, `gitleaks`, `osv-scanner`, `sqlite3` all `NOT FOUND` |
| **Network Connectivity** | Available | Verified HTTPS access to `go.dev`, `github.com`, `arxiv.org`, `modelcontextprotocol.io`, `docs.kernel.org`, `docs.pypi.org`, `docs.npmjs.com` |

## Impact on Mission 00 Execution

1. **Portable Go implementation (`cmd/kernveil`, `internal/*`) is authored in full**, targeting Go standard library (`go 1.24.0` baseline compatibility) with **zero external runtime dependencies** so builds require no third-party module fetch or CGO.
2. **Local Go compilation, unit/integration/adversarial tests, `-race`, fuzzing, coverage, benchmarks, and Go SAST/vuln checks CANNOT execute on this host** until a Go toolchain is provisioned by the user (`NOT RUN` — never reported as passed).
3. **Linux kernel isolation (`CONFINED` mode: namespaces, Landlock, seccomp, cgroups v2) remains `NOT IMPLEMENTED` / `NOT VERIFIED`** on this Windows host, matching Mission 00's explicit `GATEWAY`-first scope.
4. **Skill infrastructure integrity (`scripts/skills/verify.ps1`, `test-utilities.ps1`)** runs natively on Windows PowerShell 5.1 and remains verified.
