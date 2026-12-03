# ADR-0019: Bounded Content-Addressed Workspace Snapshots & Crash-Consistent Recovery

- **Status:** Accepted (`0.5.0-mission05`)
- **Context:** Autonomous AI coding sessions and mediated installers can modify workspace files, leaving operators needing auditable change diffs and safe local file restoration without clobbering concurrent human edits or risking symlink/hardlink traversal escapes.
- **Decision:**
  1. Implement one portable bounded content-addressed store (`internal/snapshot`, SHA-256 blobs + JSON manifests) accessed exclusively through Go `os.Root` handles (`os.OpenRoot`), rejecting host home directories, `.kernveil-*` auth/audit roots, symlinks, reparse points, special files (`FIFO`/device/socket), and excessive file counts/sizes.
  2. Detect workspace instability during capture (file modified/size-changed during streaming hash read -> fail closed).
  3. Implement immutable `RecoveryPlan` artifacts (`internal/recovery`) bound by `plan_digest`, `snapshot_id`, `target_root`, `policy_digest`, and expected current file digests (`postimage` conflict detection — zero broad force-restore bypasses).
  4. Require Mission 04 single-use capability approval in dedicated `DomainRecovery = "filesystem_recovery"` + mandatory audit commit prior to restoration, execute via durable per-file state journal + `fsync` + atomic temp-file rename + POSIX parent-dir `fsync`, and verify post-recovery digests (`RECOVERED_VERIFIED`, `PARTIAL`, `CONFLICT`, `OUTCOME_UNKNOWN`).
- **Consequences:** Safe cross-platform (`Windows` + `Linux`) workspace restoration with explicit conflict refusal and honest reporting of non-recoverable external side effects (`network`, `API`, `credential disclosure`).
