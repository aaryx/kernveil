# Filesystem Confinement Contract

Enforcement: Landlock LSM, ABI ≥ 3, applied in stage 2 before `exec`. Verified on
`6.6.87.2-microsoft-standard-WSL2`.

## 1. Granted surface

| Profile field | Rights granted | Notes |
| --- | --- | --- |
| `read_roots` | `READ_FILE`, `READ_DIR` | no `TRUNCATE`, no `WRITE_FILE`, no `EXECUTE` |
| `write_roots` | `WRITE_FILE`, `READ_FILE`, `READ_DIR`, `MAKE_{REG,DIR,SOCK,FIFO,CHAR,BLOCK,SYM}`, `REMOVE_{FILE,DIR}`, `REFER`, `TRUNCATE` | never `EXECUTE` |
| `read_files` | `READ_FILE` | file-scoped mask only |
| `write_files` | `READ_FILE`, `WRITE_FILE`, `TRUNCATE` | file-scoped mask only |
| `exec_roots` | `READ_FILE`, `READ_DIR`, `EXECUTE` | never `WRITE_FILE` or `TRUNCATE` |
| `allowed_executables` | `READ_FILE`, `EXECUTE` on the resolved file | plus ancestors' `EXECUTE` |

Everything the kernel knows about and the profile does not grant is denied, because the ruleset
handles every ABI-known right. There is no allow-by-default anywhere.

## 2. Traversal

Landlock requires `EXECUTE` on `/` and on every ancestor of an executable path. The backend grants
`EXECUTE` on `/` and on the ancestors of `exec_roots` and `allowed_executables` only, so traversal
is possible to authorised binaries and nowhere else. A read root does not imply traversal for
execution, and a directory `EXECUTE` grant alone is insufficient (measured: `/bin`-only grant denies
exec of `/bin/busybox`).

## 3. Guaranteed properties

- Reads outside all grants return `EACCES`; content never reaches the workload
  (verified with a `0600` sentinel outside every root).
- Writes outside `write_roots`/`write_files` return `EACCES` and no host file appears.
- The audit journal and session state directory are unreadable and unwritable from inside; both are
  validated to be outside every grant at profile validation time and are re-checked at launch.
- A workload cannot write a file into a granted root and then execute it: `EXECUTE` is never granted
  on a writable root.
- Rules are inherited across `exec` and cannot be relaxed by the workload; `no_new_privs` prevents a
  setuid/file-capability helper from gaining rights.
- A rule that cannot be created (missing path, unsupported right) aborts the launch with exit `4`;
  the workload never runs with a partial ruleset.

## 4. Not guaranteed

- **Applet-level execution restriction.** `allowed_executables` authorises resolved binaries. With a
  multi-call binary (`busybox`), every applet it provides is executable and reachable through any
  path that resolves to it. This is a documented limitation, demonstrated in acceptance: `/bin/echo`
  runs (busybox symlink), `/tmp/ac/otherbin` is denied (unrelated object).
- **`/proc` and `/sys`.** Not granted by generated profiles. Granting host `/proc` exposes unrelated
  process metadata; a workload that needs `/proc/self` requires an explicit narrow grant.
- **Content inspection.** No scanning, no TOCTOU guarantees about file content; the boundary is about
  access, not integrity.
- **Rollback.** There is none; writes into a granted root persist.
- **Cross-peer consistency.** Files created inside the boundary are owned by the mapped host uid
  (observed `65534`), which is visible to the host.

## 5. Verification points

`internal/sandbox/linux_enforcement_test.go`:

- `TestFilesystemAllowedReadAndWrite` — allowed read and write, with read-back equality.
- `TestFilesystemDeniesOutsideReadRoots` — sentinel read denied, no content leaked.
- `TestFilesystemDeniesWriteOutsideWriteRoots` — escape write denied, no file on host.
- `TestFilesystemDeniesHostPolicyAndState` — audit journal read and append both denied.
- Mutation `M2` (drop `MAKE_REG` from write roots) is killed by these tests.
