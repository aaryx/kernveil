# KERNVEIL Snapshot & Filesystem Recovery Threat Model (Mission 05)

## 1. Principals & Trust Roles
- **Recovery Administrator (`approver`):** Independent human operator approving bounded `DomainRecovery` plans.
- **Snapshot / Recovery Engine (`internal/snapshot`, `internal/recovery`):** Supervisor component reading enrolled workspaces and writing restorations exclusively via `os.Root`.
- **Untrusted Workload / Confined Child / MCP Server:** May create symlinks, hardlinks, special files (`FIFO`/device/socket), swap files concurrently, or corrupt workspace contents.
- **Same-User Host Process / Administrator:** May mutate workspace files asynchronously between snapshot, recovery plan creation, and recovery execution.

## 2. Protected Assets
1. Enrolled local workspace regular files & supported directories.
2. Content-addressed snapshot store blobs (`sha256/` objects) & signed/verified snapshot manifests.
3. Immutable `RecoveryPlan` artifacts & durable crash-recovery execution journals.
4. Non-enrolled host paths (`HomeDir`, `/`, `.kernveil-identity`, `.kernveil-approvals`, `.kernveil-audit`, unrelated repositories).

## 3. STRIDE Threat Matrix & Controls

| Threat Scenario | Adversary Vector | Mitigation | Honest Limitation |
|---|---|---|---|
| **Path Traversal / Symlink Escape (`../`, `symlink -> /etc/passwd`)** | Workload drops symlink inside workspace then triggers snapshot/recovery | Capture & restore strictly through `os.OpenRoot` retained root handle + explicit refusal of symlinks, reparse points, mount crossings, and special files (`FIFO`/socket/device) | Bind mounts managed by host root outside `os.Root` semantics remain out of threat model |
| **Hardlink Clobber Outside Enrolled Root (`nlink > 1`)** | Workload hardlinks workspace file to `~/.ssh/authorized_keys` | Detect `nlink > 1` cleanly where observable and always replace via atomic temp-file + `os.Rename` instead of in-place truncation | Cross-platform Windows hardlink telemetry (`GetFileInformationByHandle`) vs POSIX `stat.Nlink` explicitly distinguished |
| **Snapshot / Blob Poisoning** | Corrupt content blob in snapshot store before restore | Content-addressed SHA-256 verification on store read, before restore staging, AND post-restore file digest verification | Same-UID host attacker who rewrites BOTH snapshot manifest and blobs cleanly defeats unpinned local checksums |
| **Snapshot Leakage of Auth/Audit State** | Request snapshot covering `.kernveil-identity` or `/home/alice` | Refuse protected system, home, keyring, approval, and audit roots in snapshot enrollment validation (`ValidateSnapshotRoot`) | Workspaces containing user source secrets rely on `0700`/`0600` store permissions and exclusion from public evidence export |
| **Destructive Overwrite of Unrelated User Edits** | External user modifies `main.go` after `RecoveryPlan` creation | Recompute live file digest & object type vs `expected_current_digest` (postimage); reject on mismatch as `CONFLICT` with zero broad force-restore flag | External modifications occurring in the microsecond after final check before `rename` remain standard non-transactional FS window |
| **Confused-Deputy / Scope Widening via Approval** | Reuse MCP/installer capability or tamper `RecoveryPlan` | Dedicated `DomainRecovery` capability bound to immutable `plan_digest`, `snapshot_id`, `target_root`, `policy_digest`, and OS-atomic single-use claim | Single-file atomic replacement + durable recovery journal; multi-file restoration is NOT globally transactional |
| **Interrupted Restoration (`SIGKILL` / `ENOSPC`)** | Crash mid-multi-file apply | Durable per-step recovery journal records `PLANNED -> APPLYING -> COMPLETED / PARTIAL / OUTCOME_UNKNOWN / MANUAL_INTERVENTION_REQUIRED` and never wipes preimages | Sudden storage power loss with disabled disk write barriers can still risk un-flushed host sectors |
