# KERNVEIL Immutable Recovery Plan Contract

**Package:** `internal/recovery`  
**Status:** Active in Mission 05 (`0.5.0-mission05`)

---

## 1. Recovery Plan Structure & Pre/Post-Image Binding

Every `RecoveryPlan` (`kvplan-...`) binds canonically via `PlanDigest` (`SHA-256("kernveil-recovery-plan-v1\x00" || canonical_json)`) over:

- `schema_version` (`1`)
- `plan_id`
- `snapshot_id` & `snapshot_state_digest`
- `target_root` (enrolled via `snapshot.ValidateSnapshotRoot`)
- `expected_post_state_digest` (live root digest observed at planning time)
- `created_at_utc` & `expires_at_utc` (bounded `MaxPlanTTL = 24h`)
- Ordered `operations[]`: `RESTORE_CONTENT`, `RECREATE_FILE`, `REMOVE_CREATED`, `RESTORE_MODE`, `ENSURE_DIR`, or `MANUAL_INTERVENTION_REQUIRED`

Each operation binds both the target pre-image (`target_sha256`, `target_mode`) and expected live post-image (`expected_current_sha256`, `expected_current_mode`).

---

## 2. Non-Destructive Preview & Conflict Detection

`PreviewPlan` runs purely read-only through `os.OpenRoot(TargetRoot)`:

1. Re-verifies `plan_digest`, expiration (`ExpiresAtUTC`), and `snapshot.VerifySnapshot(SnapshotID)` blob integrity.
2. Checks `ComputeLiveStateDigest` against `ExpectedPostStateDigest`.
3. Checks every target operation's live `Lstat` and `SHA-256`.
4. Surfaces any external user edit, newly created symlink/special file, expired plan, or missing blob without exposing raw sensitive file contents.
