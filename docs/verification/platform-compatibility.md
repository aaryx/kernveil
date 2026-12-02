# KERNVEIL — Platform Compatibility Matrix (Mission 00.1)

**Verification Date:** 2026-11-29  
**Toolchain:** `go1.27.4` (`go.mod` module baseline `go 1.24.0`), workspace MinGW-w64 `gcc.exe 16.2.0` (`windows/amd64`)

## Build & Runtime Verification Status

| Platform | Compile Check | Unit / Race / Fuzz / Subprocess Runtime | Notes |
| :--- | :--- | :--- | :--- |
| `windows/amd64` | **VERIFIED** (`go build ./...`, `.artifacts/kernveil.exe`, exit `0`) | **VERIFIED** (`verify.ps1` `-race` PASS across all 12 test packages; 7-frame proxy E2E + 1,000-call endurance PASS; 5 fuzz targets PASS) | `exec_windows.go` uses `CREATE_NEW_PROCESS_GROUP` + `cmd.Process.Kill()`; child grandchild termination without Windows Job Objects is best-effort (`CONFINED` mode unavailable on Windows). |
| `linux/amd64` | **VERIFIED** (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...`, exit `0`) | **NOT RUN** (Environment blocker: WSL2 `Debian` distro missing `ext4.vhdx`; Docker daemon stopped) | [`internal/execution/exec_unix.go`](file:///d:/Project/KERNVEIL/internal/execution/exec_unix.go) compiles cleanly (`Setpgid: true` + `syscall.Kill(-pgid, SIGTERM/SIGKILL)`), but Linux runtime execution is deferred to a real Linux host or CI runner. |
| `darwin/amd64` | **VERIFIED** (`GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build ./...`, exit `0`) | **NOT RUN** (Windows host) | Compiles cleanly via `exec_unix.go` build tags (`//go:build !windows`). |

## Honest Product Platform Scope (Mission 00 / 00.1)

- `GATEWAY` and `MONITOR` modes operate across portable MCP stdio pipes and subprocess supervision.
- Linux OS-level kernel confinement (`CONFINED` mode: mount/PID/net/user namespaces, Landlock, seccomp-bpf, cgroups v2) is **NOT IMPLEMENTED** in Mission 00/00.1 and is explicitly refused by config validation and `kernveil doctor`.
