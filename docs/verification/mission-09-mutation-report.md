# Mission 09 Security Invariant Mutation Report (`Task 23`)

**Execution Mode:** Isolated `$env:TEMP` repository clones (`windows/amd64` portable targets + `WSL2 linux/amd64` kernel-confinement targets), zero edits retained in source tree during mutation runs.  
**Total Result:** **`50 / 50` Mutants Killed (`100%` Kill Rate, `0` Survivors)**.

---

## 1. Historical Suite Re-Execution (`45 / 45 KILLED`)

| Script | Scope | Applied | Killed | Survived |
|---|---|---:|---:|---:|
| [mission01-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission01-mutation-tests.ps1) | Gateway trust, schema validation, mandatory audit, duplicate/server identity (`M01`–`M08`) | `8` | **`8`** | `0` |
| [mission02-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission02-mutation-tests.ps1) | Artifact digest, supply-policy deny, unavailable metadata, plan expiry/digest/input, installer confirmation (`M02-01`–`M02-10`) | `10` | **`10`** | `0` |
| [mission031-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission031-mutation-tests.ps1) | Linux stage-2 attestation & `CapEff` (`WSL2`), host context overlap, cred paths, confined preflight (`M031-01`–`M031-06`) | `6` | **`6`** | `0` |
| [mission04-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission04-mutation-tests.ps1) | Policy deny dominance, capability token binding/expiry, self-approval, `O_EXCL` claim, monotonic clock, store isolation (`M1`–`M10`) | `10` | **`10`** | `0` |
| [mission05-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission05-mutation-tests.ps1) | Writer lock, key purpose, checkpoint divergence/ledger, evidence SHA-256, home/symlink snapshot, recovery approval/conflict/expiry (`M05_1`–`M05_11`) | `11` | **`11`** | `0` |

---

## 2. New Mission 09 Defect-Regression Mutants (`5 / 5 KILLED`)

| ID | File & Target Invariant | Regression Test Exercised | Environment | Outcome |
|---|---|---|---|---|
| **M09-01** | `internal/gateway/gateway.go`: disable `"null"` required-property schema re-check (`D-09-01`) | `TestMission09_D09_01_NullOrOmittedArgsCannotBypassRequiredSchema` | `windows/amd64` | **KILLED** |
| **M09-02** | `internal/gateway/gateway.go`: skip `RecordOutcome` transition on interrupted approved call (`D-09-02`) | `TestMission09_D09_02_InterruptedApprovedCallMarksOutcomeUnknownAndAuditsClaim` | `windows/amd64` | **KILLED** |
| **M09-03** | `internal/gateway/gateway.go`: drop `bgWG` tracking & revert pagination `ctx` to `context.Background()` (`D-09-03`) | `TestMission09_D09_03_PaginatedRefreshCatalogCancelsCleanlyOnShutdown` | `windows/amd64` | **KILLED** |
| **M09-04** | `internal/provenance/trustroot.go`: return unsafely aliased `s.doc.Records` slice in `Document()` (`D-09-04`) | `TestMission09_D09_04_TrustRootStoreConcurrencyAndDefensiveCopy` | `windows/amd64` | **KILLED** |
| **M09-05** | `internal/sandbox/builtin.go`: skip `resolvePathEvaluatingExisting` on `opts.Writable` (`D-09-05`) | `TestMission09_D09_05_NewStrictOfflineResolvesWritableAgainstEvaluatedWorkspace` | `WSL2 linux/amd64` | **KILLED** |

**Oracle Hardening Observed During Mutation Runs:** Initial execution of `M09-03` surfaced that `TestMission09_D09_03_PaginatedRefreshCatalogCancelsCleanlyOnShutdown` originally yielded with `runtime.Gosched()` without synchronizing on page-2 delivery and without checking the post-shutdown audit log for leaked `CATALOG_PAGINATION_FAILED` writes; tightening the test oracle in [gateway_m09_test.go](file:///d:/Project/KERNVEIL/internal/gateway/gateway_m09_test.go) turned `M09-03` from a survivor into a deterministic kill. `M09-05` was also explicitly executed inside WSL2 `linux/amd64` because Windows POSIX path validation exits early before exercising `os.Symlink` workspace escapes.
