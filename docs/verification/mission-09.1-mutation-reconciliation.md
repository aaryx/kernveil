# Mission 09.1 Canonical Historical Mutation Reconciliation (`Task 05`)

**Evaluated Baseline:** Merged `main` (`8230af07dd643b359a31069ea9dbb96c120bef58`).  
**Compilation Rule Enforced:** Every mutant compiled cleanly in an isolated `$env:TEMP` copy (`compiled=true`, via `.tools\go\bin\go.exe` / `go test -c`) before running its targeted regression suite; `0` compile errors and `0` working-tree modifications retained.

---

## 1. Honest Reconciliation Math (`80` Raw Entries -> `77` Unique Mutants, `77 / 77 KILLED`)

Mission 08.1 reported `75` mutants (`45` script-based + `24` markdown-documented historical + `6` M08.1). Mission 09 reported `50` mutants (`45` script-based + `5` M09) and did not re-run the `24` markdown-only or `6` M08.1 mutants. Cross-checking all scripts, markdown reports, and live source anchors reveals **3 exact duplicate pairs** (`80 - 3 = 77` unique mutants):

| Superseded / Duplicate ID | Canonical Twin Executed | Proof of Identity |
|---|---|---|
| `M03-M4` (M03) | `M031-02` ([mission031-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission031-mutation-tests.ps1)) | Both bypass supervisor `/proc/<pid>/status` `CapEff == "0000000000000000"` check in `internal/sandbox/handshake_linux.go` (`verifyStatusFields`) and both are killed by `TestVerifyStatusFieldsRejectRetainedPrivileges`. |
| `M06-MUT-02` (M06) | `M001-MUT-01` (M00.1) | Both mutate the final default-deny `e.finalize(false, config.ActionDeny, ...)` fallback at line `257` of [policy.go](file:///d:/Project/KERNVEIL/internal/policy/policy.go#L257) to `Allowed=true / ActionAllow` and are killed by `TestEngine_EvaluatePrecedenceAndDeterminism`. |
| `M06-MUT-06` (M06) | `M05_9_recovery_overwrite_conflicts` ([mission05-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission05-mutation-tests.ps1)) | Both mutate `if len(prev.Conflicts) > 0 {` -> `if false && len(prev.Conflicts) > 0 {` at line `727` of [recovery.go](file:///d:/Project/KERNVEIL/internal/recovery/recovery.go#L727). |

All **`77 / 77` unique applicable mutants** (`45` shipped script mutants + `21` unique historical markdown mutants + `6` M08.1 + `5` M09) were freshly compiled and executed against merged `main` (`8230af0`): **`77 / 77 KILLED` (`0` survived, `0` compile errors)**.

---

## 2. Shipped Script Runners Re-Executed Cleanly (`45 / 45 KILLED`)

| Script | Scope | Applied / Compiled / Killed | Execution Notes |
|---|---|---:|---|
| [mission01-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission01-mutation-tests.ps1) | M01 (`M01`–`M08`: trust binding, schema gate, pre-dispatch audit, duplicate tools, server ID) | `8 / 8 / 8` | Windows isolated `$env:TEMP` (`task-7456`) |
| [mission02-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission02-mutation-tests.ps1) | M02 (`M02-01`–`M02-10`: digest req, deny precedence, unavailable meta, provenance, plan expiry/digest, confirm, sources, store verify) | `10 / 10 / 10` | Windows isolated `$env:TEMP` (`task-7456`) |
| [mission031-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission031-mutation-tests.ps1) | M03.1 (`M031-01`–`M031-06`: stage-2 session & `CapEff` attestation, `HostContext` home overlap, cred root segments, confined installer preflight, CLI fail-closed) | `6 / 6 / 6` | Windows + WSL2 `linux/amd64` (`task-7456`) |
| [mission04-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission04-mutation-tests.ps1) | M04 (`M1`–`M10`: deny overrides `REQUIRE_APPROVAL`, action digest constant-time compare, cross-domain, expiry, self-approval, `O_EXCL`, clock floor, authz pre-dispatch audit, read-protected store) | `10 / 10 / 10` | Windows isolated `$env:TEMP` (`task-7456`) |
| [mission05-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission05-mutation-tests.ps1) | M05 (`M05_1`–`M05_11`: audit writer lock, keyring purpose, checkpoint divergence & ledger, evidence hash, snapshot home & symlinks, recovery approval/conflict/expiry, clock floor scan) | `11 / 11 / 11` | Windows isolated `$env:TEMP` (`task-7456`) |

---

## 3. Deduplicated Supplementary Inventory Re-Executed (`32 / 32 KILLED`)

| ID | Origin | Target File & Symbol | Security Invariant & Mutation | Detecting Test / Package | Platform | Compiled | Result |
|---|---|---|---|---|---|---|---|
| `M001-MUT-01` | M00.1 (twin `M06-MUT-02`) | `internal/policy/policy.go` (`Evaluate`) | Flip unmatched fallback `finalize(false, ActionDeny, ...)` -> `(true, ActionAllow, ...)` | `TestEngine_EvaluatePrecedenceAndDeterminism` | Win | Yes | **KILLED** |
| `M001-MUT-02` | M00.1 | `internal/policy/policy.go` (`Evaluate`) | Let matched `allowIDs` bypass `len(denyIDs) > 0` | `TestEngine_EvaluatePrecedenceAndDeterminism` | Win | Yes | **KILLED** |
| `M001-MUT-03` | M00.1 | `internal/gateway/gateway.go` (`handleToolCall`) | Ignore pre-dispatch `g.audit.Append(ctx, pre)` error | `TestGateway_EndToEndMediationAndSecurityInvariants` | Win | Yes | **KILLED** |
| `M001-MUT-04` | M00.1 | `internal/supplychain/supplychain.go` (`Check`) | Ignore `client.FetchMetadata` failure | `TestChecker_MockRegistriesAndAgePolicy` | Win | Yes | **KILLED** |
| `M001-MUT-05` | M00.1 | `internal/audit/audit.go` (`ValidateRecord`) | Skip `rec.RecordHash != want` check | `TestJournal_AppendVerifyRedactAndCorruption` | Win | Yes | **KILLED** |
| `M001-MUT-06` | M00.1 | `internal/protocol/protocol.go` (`ReadLineBounded`) | Skip `len(line)+len(frag) > maxBytes` guard | `TestReadLineBounded_OversizedFrame` | Win | Yes | **KILLED** |
| `M03-M1` | M03 | `internal/sandbox/profile.go` (`Validate`) | Disable `p.Mode != ModeConfined` check | `./internal/sandbox` (`^TestProfile`) | Win | Yes | **KILLED** |
| `M03-M2` | M03 | `internal/sandbox/landlock_linux.go` (`writeAccess`) | Remove `accessMakeReg` from Landlock writable roots | `TestFilesystemAllowedReadAndWrite` | WSL2 | Yes | **KILLED** |
| `M03-M3` | M03 | `internal/sandbox/stage2_linux.go` (`runStage2`) | Pass empty `Limits{}` to `applyRlimits` | `TestResourceLimitFileSizeEnforced` | WSL2 | Yes | **KILLED** |
| `M03-M5` | M03 | `internal/sandbox/profile.go` (`Environment`) | Disable `!ok` env allowlist drop | `TestEnvironmentAllowlistDropsAmbientSecrets` | WSL2 | Yes | **KILLED** |
| `M06-MUT-01` | M06 | `internal/gateway/gateway.go` (`handleToolCall`) | Skip `snap.Stale` rejection | `TestGateway_ToolsListChangedInvalidatesCatalogFailClosed` | Win | Yes | **KILLED** |
| `M06-MUT-03` | M06 | `internal/audit/audit.go` (`ValidateRecord`) | Skip `rec.PrevHash != expectedPrev` splice check | `TestAudit_ChainSpliceWithValidSelfHashRejected` | Win | Yes | **KILLED** |
| `M06-MUT-04` | M06 | `internal/approval/approval.go` (`Claim`) | Drop `StatusClaimed` from `ErrAlreadyConsumed` | `TestApprovalLifecycleApproveClaimAndOutcome` | Win | Yes | **KILLED** |
| `M06-MUT-05` | M06 | `internal/installer/installer.go` (`BuildSpec`) | Drop `"--offline"` flag from `npm ci` args | `TestBuildSpec_StrictOfflineAndNoSymlinkSwap` | Win | Yes | **KILLED** |
| `M06-MUT-07` | M06 | `internal/provenance/provenance.go` (`Verify`) | Force `matched \|\| true` on subject digest check | `TestKeyedAttestationRejectsEveryFailureMode` | Win | Yes | **KILLED** |
| `M07-MUT-01` | M07 | `internal/release/release.go` (`validateArchiveMemberPath`) | Strip `/`, `\`, `:`, NUL rejection checks | `TestVerifyArchiveSafetyRejectsTraversalAndSymlink` | Win | Yes | **KILLED** |
| `M07-MUT-02` | M07 | `internal/release/release.go` (`VerifyChecksums`) | Disable `actual != e.Digest` check | `TestChecksumsWriteParseAndNegativeVerification` | Win | Yes | **KILLED** |
| `M08-MUT-01` | M08 | `internal/netguard/netguard.go` (`ValidateIP`) | Empty `blockedSpecialPrefixes` iteration | `./internal/netguard` | Win | Yes | **KILLED** |
| `M08-MUT-02` | M08 | `internal/provenance/trustroot.go` (`UpdateRootSigned`) | Disable `version <= s.doc.ActiveVersion` rollback check | `./internal/provenance` | Win | Yes | **KILLED** |
| `M08-MUT-03` | M08 | `internal/sandbox/hostcontext.go` | Omit `h.TrustRootDir` from protected path slices | `./internal/sandbox` | Win | Yes | **KILLED** |
| `M08-MUT-04` | M08 | `internal/execution/execution.go` (`WaitDone`) | Drop `ch <- p.waitErr` post-exit delivery | `./internal/execution` | Win | Yes | **KILLED** |
| `M081-MUT-01` | M08.1 | `internal/installer/installer.go` (`Apply`) | Disable `if !planDec.Allowed` guard | `TestMediatorApply_EnforcesRequireProvenanceAndDenylistFailClosed` | Win | Yes | **KILLED** |
| `M081-MUT-02` | M08.1 | `internal/provenance/bundles.go` (`verifyPEP740`) | Turn `StatusUnsupported` fail-closed PEP 740 into `StatusVerified=true` | `./internal/provenance` | Win | Yes | **KILLED** |
| `M081-MUT-03` | M08.1 | `internal/provenance/trustroot.go` (`UpdateRootSigned`) | Skip `ed25519.VerifyWithOptions` (`Ed25519ctx`) signature check | `./internal/provenance` | Win | Yes | **KILLED** |
| `M081-MUT-04` | M08.1 | `internal/execution/execution.go` (`Shutdown`) | Remove `p.closeOnce.Do` serialization | `TestManagedProcess_ConcurrentShutdownRaceSafe` (`-race`) | Win | Yes | **KILLED** |
| `M081-MUT-05` | M08.1 | `internal/recovery/recovery.go` (`Apply`) | Ignore `RECOVERY_APPROVED` pre-dispatch audit error | `TestRecovery_M081_PreDispatchRecoveryApprovedAuditFailsClosed` | Win | Yes | **KILLED** |
| `M081-MUT-06` | M08.1 | `internal/netguard/netguard.go` (`SafeDialContextWithResolver`) | Skip pre-DNS `parsedAddr.Zone() != ""` check | `./internal/netguard` | Win | Yes | **KILLED** |
| `M09-01` | M09 | `internal/gateway/gateway.go` (`validateArguments`) | Skip `"null"` required-property schema re-check | `TestMission09_D09_01_NullOrOmittedArgsCannotBypassRequiredSchema` | Win | Yes | **KILLED** |
| `M09-02` | M09 | `internal/gateway/gateway.go` (`failIncompleteRequests`) | Skip `RecordOutcome` on interrupted approved calls | `TestMission09_D09_02_InterruptedApprovedCallMarksOutcomeUnknownAndAuditsClaim` | Win | Yes | **KILLED** |
| `M09-03` | M09 | `internal/gateway/gateway.go` (`observeToolsListWithContext`) | Drop `bgWG` and revert pagination `ctx` to `context.Background()` | `TestMission09_D09_03_PaginatedRefreshCatalogCancelsCleanlyOnShutdown` | Win | Yes | **KILLED** |
| `M09-04` | M09 | `internal/provenance/trustroot.go` (`Document`) | Skip `Records` slice copy in `Document()` | `TestMission09_D09_04_TrustRootStoreConcurrencyAndDefensiveCopy` | Win | Yes | **KILLED** |
| `M09-05` | M09 | `internal/sandbox/builtin.go` (`NewStrictOffline`) | Skip `resolvePathEvaluatingExisting` on `opts.Writable` | `TestMission09_D09_05_NewStrictOfflineResolvesWritableAgainstEvaluatedWorkspace` | WSL2 | Yes | **KILLED** |

**Explicit Historical Gaps Retained Honestly:** Consistent with [mission-03-mutation-report.md](mission-03-mutation-report.md) Section 3, explicit isolated mutation runs for `CLONE_NEWNET` omission (tested behaviorally by `TestNetworkNamespaceHasNoConnectivity`) and `stage2_linux.go:183` between-authz-and-exec symlink swap (tested behaviorally by `TestExecutableContract_SymlinkAndUnauthorizedCopy`) remain unmutated by script; no claim is fabricated beyond those `77` executed mutants.
