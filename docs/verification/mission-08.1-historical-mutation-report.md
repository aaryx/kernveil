# Mission 08.1 Historical & Security Invariant Mutation Report (`M081-015`)

**Execution Scope:** All 5 shipped PowerShell mutation runners (`scripts/dev/mission0*-mutation-tests.ps1`), all 24 markdown-documented historical mutants from Missions `00.1`, `03`, `06`, `07`, and `08` (executed via an isolated `$env:TEMP` scratch runner), plus 6 new Mission 08.1 security-closure mutants covering `D-081-01`, `D-081-02`, `D-081-03`, `D-081-06`, `D-081-07`, and `D-081-09`.

**Aggregate Verified Score:** **`75 / 75 KILLED (100% kill rate, 0 survivors)`** with `0` mutations left in the working tree.

---

## 1. Script Drift Fixes & Real Test Blind Spots Closed

Running every shipped mutation script against current `HEAD` uncovered genuine script-drift issues and three test-assertion blind spots — all repaired honestly without weakening invariants:

1. **Missing `go.sum` in Isolated Temp Copies (5 shipped scripts):** [mission01-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission01-mutation-tests.ps1), [mission02-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission02-mutation-tests.ps1), [mission031-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission031-mutation-tests.ps1), [mission04-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission04-mutation-tests.ps1), and [mission05-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission05-mutation-tests.ps1) copied only `go.mod` into isolated temp directories, causing compilation failure on `github.com/sigstore/sigstore-go/pkg/bundle`. All 5 scripts now copy `go.sum` alongside `go.mod`, and `mission031-mutation-tests.ps1` now points `GOMODCACHE`/`GOCACHE` at `.gocache\pkg\mod` and `.gocache\build` matching [go.ps1](file:///d:/Project/KERNVEIL/scripts/dev/go.ps1).
2. **`M10_sandbox_allow_reading_identity_approval_stores` Target Anchor ([mission04-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission04-mutation-tests.ps1)):** Updated the `Find` snippet to match `D-081-05`'s expanded `readProtected` slice containing `h.TrustRootDir` (`hostcontext.go:160`) while keeping the destructive `Replace` removing `IdentityDir`, `ApprovalDir`, `SnapshotDir`, `RecoveryDir`, and `TrustRootDir`.
3. **Discovered & Closed Blind Spots in Mission 08.1 (`D-081` Suite):**
   - **`M081-MUT-04` (`Shutdown` `closeOnce` concurrency race):** Adding concurrent 4-goroutine `Shutdown()` contention in `TestManagedProcess_ConcurrentShutdownRaceSafe` ([execution_m081_test.go](file:///d:/Project/KERNVEIL/internal/execution/execution_m081_test.go)) + running `-race` deterministically kills removal of `p.closeOnce.Do(...)`.
   - **`M081-MUT-05` (`RECOVERY_APPROVED` pre-dispatch audit failure):** Existing `TestSnapshotAndRecovery_ExcludeTrustRootAndAuditBeforeMutation` closed `auditLog` *before* `AuthorizeAction`, failing before `recovery.go:786` (`RECOVERY_APPROVED`) was reached. Added a clean `Store.beforeApprovedAudit` test fault point ([recovery.go](file:///d:/Project/KERNVEIL/internal/recovery/recovery.go)) and `TestRecovery_M081_PreDispatchRecoveryApprovedAuditFailsClosed` ([recovery_m081_test.go](file:///d:/Project/KERNVEIL/internal/recovery/recovery_m081_test.go)) closing `auditLog` immediately after `StateApplying` journal persistence; verified zero workspace file modification and fail-closed `OUTCOME_UNKNOWN`.
   - **`M081-MUT-06` (`parsedAddr.Zone()` bypass under `allowLoopback=true`):** Existing `[fe80::1%eth0]:443` tests were doubly blocked by `IsLinkLocalUnicast()`, masking `parsedAddr.Zone() != ""` removal. Added `[::ffff:127.0.0.1%lo0]:<port>` with `allowLoopback=true` against a local TCP listener ([netguard_m081_test.go](file:///d:/Project/KERNVEIL/internal/netguard/netguard_m081_test.go)), proving the zone check itself rejects the request before dialing.

---

## 2. Shipped Script Campaigns (`45 / 45 KILLED`)

| Script | Mission Scope | Killed / Total | Platform Scope | Exit |
| :--- | :--- | :---: | :--- | :---: |
| [mission01-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission01-mutation-tests.ps1) | M01 MCP Trust, Schema, Audit, Server ID | **8 / 8** | Windows `amd64` | `0` |
| [mission02-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission02-mutation-tests.ps1) | M02 Supply Policy, Plan Digest, Offline Installer | **10 / 10** | Windows `amd64` | `0` |
| [mission031-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission031-mutation-tests.ps1) | M03.1 Kernel Attestation, HostContext, CLI Fail-Closed | **6 / 6** | Windows + WSL2 Linux (`M031-02` native `/proc` status) | `0` |
| [mission04-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission04-mutation-tests.ps1) | M04 Policy Precedence, Capabilities, Approval, HostContext | **10 / 10** | Windows `amd64` | `0` |
| [mission05-mutation-tests.ps1](file:///d:/Project/KERNVEIL/scripts/dev/mission05-mutation-tests.ps1) | M05 Audit Lock, Keyring, Checkpoint, Evidence, Snapshot, Recovery | **11 / 11** | Windows `amd64` | `0` |

---

## 3. Markdown-Documented Historical Campaigns (`24 / 24 KILLED`)

| Mutant ID | Historical Mission | Target File | Security Invariant Weakened | Killing Verification | Result |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `M001-MUT-01` | M00.1 | `internal/policy/policy.go` | Default-deny unmatched fallback -> `ActionAllow` | `TestEngine_EvaluatePrecedenceAndDeterminism` | **KILLED** |
| `M001-MUT-02` | M00.1 | `internal/policy/policy.go` | Evaluate `allowIDs` before `denyIDs` | `TestEngine_EvaluatePrecedenceAndDeterminism` | **KILLED** |
| `M001-MUT-03` | M00.1 | `internal/gateway/gateway.go` | Ignore mandatory pre-dispatch `audit.Append` error | `TestGateway_EndToEndMediationAndSecurityInvariants` | **KILLED** |
| `M001-MUT-04` | M00.1 | `internal/supplychain/supplychain.go` | Allow on `FetchMetadata` failure | `TestChecker_MockRegistriesAndAgePolicy` | **KILLED** |
| `M001-MUT-05` | M00.1 | `internal/audit/audit.go` | Skip `rec.RecordHash != want` check | `TestJournal_AppendVerifyRedactAndCorruption` | **KILLED** |
| `M001-MUT-06` | M00.1 | `internal/protocol/protocol.go` | Skip `len(line)+len(frag) > maxBytes` frame bound | `TestReadLineBounded_OversizedFrame` | **KILLED** |
| `M03-M1` | M03 | `internal/sandbox/profile.go` | Skip `ModeConfined` enforcement check | `TestProfile` | **KILLED** |
| `M03-M2` | M03 | `internal/sandbox/landlock_linux.go` | Remove `accessMakeReg` from Landlock `writeAccess` | `TestFilesystemAllowedReadAndWrite` (WSL2 Linux) | **KILLED** |
| `M03-M3` | M03 | `internal/sandbox/stage2_linux.go` | Pass empty `Limits{}` to `applyRlimits` | `TestResourceLimitFileSizeEnforced` (WSL2 Linux) | **KILLED** |
| `M03-M4` | M03 | `internal/sandbox/handshake_linux.go` | Bypass supervisor `/proc` `CapEff` verification | `TestVerifyStatusFieldsRejectRetainedPrivileges` (WSL2 Linux) | **KILLED** |
| `M03-M5` | M03 | `internal/sandbox/profile.go` | Bypass `Environment` allowlist filter | `TestEnvironmentAllowlistDropsAmbientSecrets` (WSL2 Linux) | **KILLED** |
| `M06-MUT-01` | M06 | `internal/gateway/gateway.go` | Skip `snap.Stale` catalog invalidation | `TestGateway_ToolsListChangedInvalidatesCatalogFailClosed` | **KILLED** |
| `M06-MUT-02` | M06 | `internal/policy/policy.go` | Finalize unmatched fallback as `Allowed=true` | `TestEngine_EvaluatePrecedenceAndDeterminism` | **KILLED** |
| `M06-MUT-03` | M06 | `internal/audit/audit.go` | Skip `rec.PrevHash != expectedPrev` splice check | `TestAudit_ChainSpliceWithValidSelfHashRejected` | **KILLED** |
| `M06-MUT-04` | M06 | `internal/approval/approval.go` | Allow replay of `StatusClaimed` approval | `TestApprovalLifecycleApproveClaimAndOutcome` | **KILLED** |
| `M06-MUT-05` | M06 | `internal/installer/installer.go` | Drop `--offline` from `npm ci` args | `TestBuildSpec_StrictOfflineAndNoSymlinkSwap` | **KILLED** |
| `M06-MUT-06` | M06 | `internal/recovery/recovery.go` | Skip live-workspace `prev.Conflicts` check | `TestRecoveryDetectsExternalConflictAndRefusesOverwrite` | **KILLED** |
| `M06-MUT-07` | M06 | `internal/provenance/provenance.go` | Force subject digest match `matched \|\| true` | `TestKeyedAttestationRejectsEveryFailureMode` | **KILLED** |
| `M07-MUT-01` | M07 | `internal/release/release.go` | Disable archive path leading `/`, `\`, `:`, NUL check | `TestVerifyArchiveSafetyRejectsTraversalAndSymlink` | **KILLED** |
| `M07-MUT-02` | M07 | `internal/release/release.go` | Bypass SHA-256 digest mismatch in `VerifyChecksums` | `TestChecksumsWriteParseAndNegativeVerification` | **KILLED** |
| `M08-MUT-01` | M08 | `internal/netguard/netguard.go` | Skip `blockedSpecialPrefixes` IP check loop | `./internal/netguard` | **KILLED** |
| `M08-MUT-02` | M08 | `internal/provenance/trustroot.go` | Skip `version <= s.doc.ActiveVersion` rollback guard | `./internal/provenance` | **KILLED** |
| `M08-MUT-03` | M08 | `internal/sandbox/hostcontext.go` | Exclude `h.TrustRootDir` from protected paths | `./internal/sandbox` | **KILLED** |
| `M08-MUT-04` | M08 | `internal/execution/execution.go` | Drop `ch <- p.waitErr` in `WaitDone()` post-exit | `./internal/execution` | **KILLED** |

---

## 4. Mission 08.1 New Security Invariant Mutants (`6 / 6 KILLED`)

| Mutant ID | Defect Ref | Target File | Security Invariant Weakened | Killing Verification | Result |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `M081-MUT-01` | `D-081-01` | `internal/installer/installer.go` | Skip `EvaluatePlanMeta` fail-closed policy enforcement | `TestMediatorApply_EnforcesRequireProvenanceAndDenylistFailClosed` | **KILLED** |
| `M081-MUT-02` | `D-081-02` | `internal/provenance/bundles.go` | Fail open on PEP 740 Fulcio/Rekor OIDC without trust root | `./internal/provenance` | **KILLED** |
| `M081-MUT-03` | `D-081-03` | `internal/provenance/trustroot.go` | Bypass `Ed25519ctx` update signature verification | `./internal/provenance` | **KILLED** |
| `M081-MUT-04` | `D-081-06` | `internal/execution/execution.go` | Remove `p.closeOnce.Do` serialization in `Shutdown()` | `TestManagedProcess_ConcurrentShutdownRaceSafe` (`-race`) | **KILLED** |
| `M081-MUT-05` | `D-081-07` | `internal/recovery/recovery.go` | Ignore `RECOVERY_APPROVED` pre-dispatch audit error | `./internal/recovery` (incl. `TestRecovery_M081_PreDispatchRecoveryApprovedAuditFailsClosed`) | **KILLED** |
| `M081-MUT-06` | `D-081-09` | `internal/netguard/netguard.go` | Skip `parsedAddr.Zone() != ""` pre-DNS literal rejection | `./internal/netguard` (incl. `[::ffff:127.0.0.1%lo0]` test) | **KILLED** |
