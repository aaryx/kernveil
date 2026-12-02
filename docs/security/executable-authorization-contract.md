# Executable Authorization Contract

**Implementation:** [`internal/sandbox/profile.go`](../../internal/sandbox/profile.go), [`internal/sandbox/launcher_linux.go`](../../internal/sandbox/launcher_linux.go), [`internal/sandbox/stage2_linux.go`](../../internal/sandbox/stage2_linux.go)

## 1. What `allowed_executables` Authorizes

1. **Supervisor Resolution:** `resolveExecutable` resolves all symlinks (`filepath.EvalSymlinks`) on the requested executable path and confirms regular-file execute mode (`0111`).
2. **Exact Allowlist & Tree Containment:**
   - The resolved canonical object must match an entry in `profile.AllowedExecutables` (`AuthorizesExecutable`).
   - `AllowedExecutables` must sit under `ExecRoots` and **never** inside `WriteRoots`.
3. **Stage-2 Pre-Exec Re-Verification:**
   - Stage 2 executes the caller-requested path (preserving `argv[0]` semantics for multi-call binaries), immediately after re-resolving symlinks and asserting `resolved == spec.ResolvedExecutable` (`stage2_linux.go:177-183`).
   - Any symlink re-point between supervisor check and ACK fails closed before `syscall.Exec`.

## 2. Explicit Boundaries & Non-Claims

- **Multi-call binaries:** Because Linux Landlock `ACCESS_FS_EXECUTE` is path-beneath and requires ancestor directory traversal `EXECUTE`, authorizing `/bin/busybox` (e.g. via `/bin/sh` or `/bin/echo`) permits executing sibling applets implemented by that resolved binary. Unlisted standalone copies outside `allowed_executables` remain refused before dispatch (verified by `TestExecutableContract_SymlinkAndUnauthorizedCopy`).
- **Interpreters (`python3`, `node`, `sh`):** Authorizing an interpreter binary authorizes invoking that interpreter binary; it **does not** verify script integrity at interpreter runtime. Strict installer workflows (`internal/installer`) rely on fixed plan-derived flags (`--require-hashes --no-deps --only-binary=:all:` for pip, `--ignore-scripts` for npm) and Landlock write/read bounds rather than claiming interpreter script hashing.
- **Descendant exec mediation:** Once `syscall.Exec` transfers control to an authorized executable inside an `ExecRoot`, Landlock constrains which filesystem subtrees contain executable files; it does not enforce per-command argument rules on child `execve` calls.
