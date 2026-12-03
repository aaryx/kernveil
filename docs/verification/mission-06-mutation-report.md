# Mission 06 Security Mutation Campaign Report (`M06-031`)

**Mission Version:** `0.6.0-mission06`
**Methodology:** Single-line semantic security mutations injected directly into enforcement code paths, verified with targeted security test execution (confirming non-zero failure = `KILLED`), and immediately restored byte-for-byte in a `try { ... } finally { ... }` harness so zero source mutations remain.

## 1. Initial Run -> Real Test Gap Found (`MUT-03`)
In the initial 7-mutant pass:
- `MUT-01`, `MUT-04`, `MUT-05`, `MUT-06`, `MUT-07` were killed immediately.
- `MUT-02` initially ran with `-run=TestPolicy` which excluded `TestEngine_EvaluatePrecedenceAndDeterminism` (fixed in final run).
- **`MUT-03` genuinely survived** when removing `if rec.PrevHash != expectedPrev` in `internal/audit/audit.go:563`, because existing tamper tests altered payload fields or `RecordHash` without testing a cross-journal chain splice whose `RecordHash` is internally valid for its own altered `PrevHash`!

**Fix Added:** `TestAudit_ChainSpliceWithValidSelfHashRejected` in [audit_m06_test.go](file:///d:/Project/KERNVEIL/internal/audit/audit_m06_test.go), which splices record 2 from an independent valid journal `b.jsonl` onto record 1 of `a.jsonl`. That record preserves a valid self-computed `RecordHash` and `Sequence: 2`, failing solely on `rec.PrevHash != expectedPrev`.

## 2. Final Verified 7/7 Mutation Score

| Mutant ID | File & Line | Security Invariant Weakened | Exact Mutation Applied | Killing Test | Result |
|---|---|---|---|---|---|
| `MUT-01` | [gateway.go](file:///d:/Project/KERNVEIL/internal/gateway/gateway.go#L509) | Fail closed on stale catalog (`CATALOG_STALE`) | `if snap.Stale && ...` -> `if false && snap.Stale && ...` | `TestGateway_ToolsListChangedInvalidatesCatalogFailClosed` | **KILLED** (`exit=1`, `60.03s`) |
| `MUT-02` | [policy.go](file:///d:/Project/KERNVEIL/internal/policy/policy.go#L257) | Policy default-deny fallback | `e.finalize(false, config.ActionDeny, ...)` -> `e.finalize(true, config.ActionAllow, ...)` | `TestEngine_EvaluatePrecedenceAndDeterminism` | **KILLED** (`exit=1`, `0.00s`) |
| `MUT-03` | [audit.go](file:///d:/Project/KERNVEIL/internal/audit/audit.go#L563) | Audit hash chain `prev_hash` linkage | `if rec.PrevHash != expectedPrev` -> `if false && rec.PrevHash != expectedPrev` | `TestAudit_ChainSpliceWithValidSelfHashRejected` | **KILLED** (`exit=1`, `0.03s`) |
| `MUT-04` | [approval.go](file:///d:/Project/KERNVEIL/internal/approval/approval.go#L677) | Single-use approval claim replay protection | Removed `StatusClaimed` from `ErrAlreadyConsumed` switch case | `TestApprovalLifecycleApproveClaimAndOutcome` | **KILLED** (`exit=1`, `0.06s`) |
| `MUT-05` | [installer.go](file:///d:/Project/KERNVEIL/internal/installer/installer.go#L625) | Strict `--offline` flag on `npm ci` | Dropped `"--offline"` from `npm ci` argv | `TestBuildSpec_StrictOfflineAndNoSymlinkSwap` | **KILLED** (`exit=1`, `0.01s`) |
| `MUT-06` | [recovery.go](file:///d:/Project/KERNVEIL/internal/recovery/recovery.go#L726) | Recovery live-state conflict gate | `if len(prev.Conflicts) > 0` -> `if false && len(prev.Conflicts) > 0` | `TestRecoveryDetectsExternalConflictAndRefusesOverwrite` | **KILLED** (`exit=1`, `0.11s`) |
| `MUT-07` | [provenance.go](file:///d:/Project/KERNVEIL/internal/provenance/provenance.go#L296) | Attestation subject-digest binding | `matched` -> `matched \|\| true` | `TestKeyedAttestationRejectsEveryFailureMode` | **KILLED** (`exit=1`, `0.00s`) |

**Final Score:** **`7 / 7` (`MUTATION_SCORE=7/7`)** — `100%` of security enforcement mutants detected and killed.
