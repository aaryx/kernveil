# Mission 04 Durability Assurance Addendum (Mission 05 M05-003)

**Status:** Verified with `-race` unit and fault-injection tests  
**Shared Durability Package:** `internal/safefs`

---

## 1. Audited Store Paths & Fixed Hazards

| ID | Store / File | Previously Observed Hazard | Mitigation Implemented & Verified |
| :--- | :--- | :--- | :--- |
| `D-05-01` | `internal/approval/approval.go` (`ClaimSingleUse`) | Store lock released between verification (Step 1) and tombstone `O_CREATE\|O_EXCL` (Step 2), allowing concurrent `RevokeTarget` TOCTOU; Step 2 omitted POSIX parent-dir `fsync`; Step 3 ignored `saveRequestUnlocked` error. | Unified Steps 1–3 under a single `safefs.LockFile` critical section; routed claim creation through `safefs.WriteExclusiveFile(..., removeOnError=false)` (sync + POSIX parent-dir sync, fail-closed partial tombstone); propagated Step 3 write failures; added strict `InspectClaim` rejecting 0-byte/corrupt tombstones (`ErrCorruptState`). |
| `D-05-02` | `internal/approval/approval.go`, `internal/identity/session.go` (`advanceClockFloorUnlocked`) | Deleting `clock-floor.json` allowed timestamps older than already-persisted records without raising `ErrClockRollback` / `ErrSessionClockRollback`. | When `clock-floor.json` is absent, both stores now scan existing persisted records (`requests/` or `identity-sessions/`) and enforce the maximum recorded `UpdatedAtUTC`/`CreatedAtUTC` floor fail-closed. |
| `D-05-03` | `internal/audit/audit.go` (`OpenJournal`) | Single-process `sync.Mutex` only; two concurrent OS processes opening the same `audit.jsonl` could interleave writes and produce duplicate `sequence` numbers. | `OpenJournal` now acquires an exclusive non-blocking OS lock (`safefs.TryLockFile(path + ".lock")` via `flock` / Windows `LockFileEx`), returning `ErrJournalLocked` on contention and releasing cleanly on `Close()`. |
| `D-05-04` | `internal/keyring/keyring.go`, `internal/identity/session.go`, `internal/approval/approval.go` | Duplicated temp-write/rename helpers across packages with inconsistent parent-directory `fsync` and lock handling. | Consolidated onto `internal/safefs` (`WriteAtomicReplace`, `WriteExclusiveFile`, `LockFile`, `ReadBoundedFile`, `DecodeStrictJSON`). |

---

## 2. Platform Sync & Durability Boundary Statement

- **POSIX (`linux`):** `safefs.SyncParentDir` opens the target directory read-only and invokes `(*os.File).Sync()` after atomic rename or exclusive file creation so directory entry updates reach the kernel VFS / filesystem sync boundary before returning.
- **Windows (`windows`):** NTFS directory handles cannot be flushed identically to POSIX directory FDs in pure Go (`safefs.SyncParentDir` is a documented no-op on `runtime.GOOS == "windows"` while file data `Sync()` executes via `FlushFileBuffers`).
- **Scope Limit:** These controls protect against process crashes (`SIGKILL`, panic, mid-write `os.Rename` interruption) and cross-process concurrent races verified under `WriteAtomicReplaceWithHooks` and `-race` tests. They do **not** claim physical sudden-power-loss immunity across unverified disk write caches, hypervisors, or network/cloud filesystems (`9P`/`DrvFs`).
