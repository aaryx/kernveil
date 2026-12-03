# KERNVEIL Audit, Evidence & Recovery Architecture (`0.5.0-mission05`)

```
[runtimeexec.Start/Run] ---> [snapshot.Store] (os.OpenRoot + SHA-256 blobs)
         |                             |
         v                             v
[audit.Journal v4]            [recovery.Store]
  (safefs exclusive lock)       CreatePlan -> PreviewPlan -> ApplyPlan
         |                                         |
         v                                         v
[checkpoint.Store]                       [authorization.Service]
  PurposeCheckpoint Ed25519ctx              DomainRecovery single-use claim
         |
         +---> [incident.Reconstruct] ---> [evidence.ExportBundle / VerifyBundleOffline]
                 Observed / Conclusions / Gaps     PurposeEvidence Ed25519ctx + os.Root
```

## Key Security Properties

1. **Cross-Process Crash Durability (`internal/safefs`):** Shared exclusive locks (`flock`/`LockFileEx`), atomic temp+sync+rename+POSIX parent dir fsync, strict duplicate-key/trailing-token JSON decoding.
2. **Key Purpose Isolation (`internal/keyring`):** `PurposeCapability`, `PurposeCheckpoint`, and `PurposeEvidence` enforce strict separation across signing domains.
3. **HostContext Store Isolation (`internal/sandbox`):** Confined sandboxes are prevented from reading OR writing `AuditDir`, `StateDir`, `IdentityDir`, `ApprovalDir`, `SnapshotDir`, and `RecoveryDir`.
4. **Containment (`os.OpenRoot`):** Snapshot capture, evidence verification, and recovery file mutations never traverse host paths outside their enrolled `os.Root` handle.
