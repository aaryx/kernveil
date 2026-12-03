# Mission 06 Fault-Injection & Resilience Report (`M06-029`)

**Mission Version:** `0.6.0-mission06`

All fault-injection suites verify that KERNVEIL fails closed under disk/lock errors, corrupted state, clock rollback, crash simulation, timeout/cancellation, and stale protocol updates — never falsely reporting success.

## 1. Fault-Injection Matrix

| Subsystem | Test Case | Fault Mode Injected | Verified Fail-Closed Behavior | Verdict |
|---|---|---|---|---|
| **SafeFS / Storage Locks** | `TestSafeFS_FaultHooksStrictJSONAndLocks`, `TestSafeFS_AtomicFaultInjectionAndStrictJSON`, `TestSafeFS_CrossProcessExclusiveLock` | Pre-write/pre-rename/pre-sync atomic fault hooks, trailing-junk JSON, concurrent cross-process `flock`/`LockFileEx` | Atomic write aborts without clobbering prior committed file; strict decoder rejects malformed JSON; second lock waiter blocks or returns `ErrLocked` | **PASS** (`-race`) |
| **Approval & Clock Rollback** | `TestDurabilityCorruptClaimTombstoneFailsClosed`, `TestDurabilityMissingClockFloorStillDetectsRollback`, `TestApprovalQueueFloodDenyRevokeExpiryAndClockRollback` | Truncated/corrupt tombstone JSON, deleted `clock-floor.json`, wall-clock jump backward, pending queue overflow (`limit=32`) | Corrupt tombstones block re-claim; deleted floor triggers fail-closed rollback detection; excess approvals denied; expired/revoked requests never approve | **PASS** (`-race`) |
| **Workspace Recovery** | `TestRecoveryFaultInjectionPartialStateTrackedFailClosed`, `TestRecoveryDetectsExternalConflictAndRefusesOverwrite`, `TestJourneyEF_SnapshotRecoveryCheckpointEvidenceAndFaultMatrix` | `FaultHooks.BeforeOp` returning `safefs.ErrLocked` mid-apply; external file modification between preview & apply | Records `OUTCOME_UNKNOWN` / `CONFLICT` in durable execution journal; refuses blind overwrite of conflicting target | **PASS** (`-race`) |
| **MCP Gateway & Upstream** | `TestGateway_TimeoutAndMaxInFlight`, `TestGateway_ToolsListChangedInvalidatesCatalogFailClosed`, `TestTrustStateCorruptStoreIsUnavailable`, `TestAdversarial_CancellationRaceAndUpstreamDisconnect` | Hung upstream tool call, `notifications/tools/list_changed`, corrupted trust JSON store, mid-flight cancel + EOF | `max_in_flight` & timeout return deterministic JSON-RPC error; invalidation triggers `CATALOG_STALE`; corrupt trust returns `UNAVAILABLE` | **PASS** (`-race`) |
| **Linux Kernel Sandbox** | `TestTimeoutTerminatesWorkloadAndCleansUp`, `TestLinuxCgroupV2AggregateLimitsAndFailClosed`, `TestAttestation_RejectsMismatchMissingAndCorruptEvidence` | Missing `cgroup_parent_path`, workload fork bomb under `pids.max=2`, workload timeout, tampered stage-2 JSON evidence | Invalid cgroup parent refuses before workload execution (`SANDBOX_DENIED_PLATFORM`); fork bomb stopped with `Resource temporarily unavailable`; tampered evidence fails attestation pre-ACK | **PASS** (`verify-linux.ps1`) |
