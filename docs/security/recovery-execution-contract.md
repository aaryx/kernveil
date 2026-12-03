# KERNVEIL Recovery Execution & Single-Use Authorization Contract

**Package:** `internal/recovery`  
**Status:** Active in Mission 05 (`0.5.0-mission05`)

---

## 1. Mandatory Pre-Execution Controls

`ApplyPlan` refuses to open or mutate any file inside `TargetRoot` unless ALL preconditions pass under the per-target-root exclusive lock:

1. **Non-expired, untampered plan:** `PlanDigest` and `ExpiresAtUTC` verified.
2. **Zero conflicts & zero unsupported nodes:** `PreviewPlan` reports `Conflicts == nil` and `NonRecoverable == nil`. Any external user edit, symlink swap, or special node aborts fail-closed (`ErrConflict` / `ErrUnsupportedTarget`) and logs `RECOVERY_CONFLICT`.
3. **Single-use `filesystem_recovery` approval + capability claim:** Invokes `authorization.Service.AuthorizeAction` (`DomainRecovery`) binding `RecoveryPlanID`, `RecoveryPlanDigest`, `TargetRoot`, `SnapshotID`, `ExpectedPostStateDigest`, `SessionID`, and `PolicyDigest`, claiming the OS-atomic tombstone AND appending `CAPABILITY_CLAIMED` BEFORE touching any target file.

---

## 2. Durable State Machine & Post-Recovery Verification

Persisted execution journal transitions:

`PLANNED` -> `VALIDATED` -> `APPLYING` -> (`COMPLETED` -> `RECOVERED_VERIFIED` | `PARTIAL` | `OUTCOME_UNKNOWN` | `CONFLICT` | `MANUAL_INTERVENTION_REQUIRED`)

- File writes stage in the target parent directory via `os.Root.OpenFile(..., O_CREATE|O_EXCL|O_WRONLY, perm)` from SHA-256-verified snapshot blobs, `Sync()`, `Close()`, `root.Rename()`, and `safefs.SyncParentDir()`.
- Mid-apply crashes record exact `applied_ops[]` and `failed_op` into `<plan_id>.run.json`, mark the approval `OUTCOME_UNKNOWN`, and append `RECOVERY_PARTIAL`.
- Successful execution immediately runs `VerifyRecoveredState` comparing live `ComputeLiveStateDigest` via `os.Root` against `Snapshot.StateDigest` before emitting `RECOVERY_VERIFIED`.
