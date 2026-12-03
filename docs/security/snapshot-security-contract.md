# KERNVEIL Bounded Snapshot Security Contract

**Package:** `internal/snapshot`  
**Status:** Active in Mission 05 (`0.5.0-mission05`)

---

## 1. Root Enrollment & Containment Rules

1. `ValidateSnapshotRoot` rejects:
   - `/` or OS drive roots (`C:\`),
   - The operator's host home directory (`os.UserHomeDir()`),
   - Symlinked root directories (`os.Lstat` check),
   - Any directory overlapping `SnapshotDir`, `AuditDir`, `StateDir`, `IdentityDir`, `ApprovalDir`, `PolicyDirs`, `TrustDirs`, or `RecoveryDir`.
2. Every workspace traversal and file read inside the target root runs exclusively through Go stdlib `os.OpenRoot(absRoot)` (`openat2`/`openat` on Linux, handle containment on Windows). Raw `filepath.Join` opens against host workspace paths are prohibited.

---

## 2. Symlinks, Special Files & Quotas

- Symlinks (`ModeSymlink`), named pipes (`ModeNamedPipe`), sockets (`ModeSocket`), devices (`ModeDevice`/`ModeCharDevice`), and irregular reparse points (`ModeIrregular`) are **never followed or opened**.
- By default they are classified as `UNSUPPORTED` (`Recoverable=false`, `VerifiedClean=false`); when `RejectSpecials=true`, capture fails closed with `ErrInvalidRoot`.
- Hard-link counts (`stat_unix.go` `st.Nlink > 1`) are recorded on regular files and noted during recovery because atomic rename replaces only the target directory entry rather than aliasing shared hard-linked inodes.
- Resource quotas (`MaxFiles`, `MaxFileBytes`, `MaxTotalBytes`, `MaxDepth`) fail closed with `ErrLimitExceeded`.
- Concurrent size, mode, or mtime changes between `Lstat`, `Read`, and post-read `Lstat` fail closed with `ErrConcurrentModification`.

---

## 3. Content-Addressed Storage & Causality Limit

- File contents are stored under `blobs/<2-hex>/<sha256>` atomically via `safefs.WriteAtomicReplace`. Reads verify `sha256(bytes) == expectedDigest` before returning (`ErrBlobCorrupt` otherwise).
- `Diff` and `DiffLive` state explicitly that workspace deltas observe local filesystem states only and cannot assign exclusive causal blame when concurrent processes share write access.
