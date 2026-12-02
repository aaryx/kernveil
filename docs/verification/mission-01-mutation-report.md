# Mission 01 Security Mutation Report

Harness: `scripts/dev/mission01-mutation-tests.ps1`.
Method: for each mutation, the repository source is copied to an isolated temp directory, the
mutation is applied there, the tree must **compile**, then a targeted regression test is run. A
mutation counts as *detected* only if it compiles and the targeted test fails. The real workspace
is never modified; the temp tree is removed.

## 1. Results

**8 applied, 8 compiled, 8 detected, 0 surviving.**

| # | Mutation | Invariant attacked | Target test | Result |
| --- | --- | --- | --- | --- |
| M01 | Disable global trust requirement (`if false && e.trustRequired`) | Global `trust.required` cannot be bypassed | `TestGlobalTrustRequirement` | detected |
| M02 | Make rule trust binding always match (`if false`) | A trust-requiring rule cannot match untrusted tools | `TestTrustAndFingerprintBinding` | detected |
| M03 | Skip schema validation gate (`if false && …SchemaValidationEnabled`) | Invalid arguments cannot be dispatched | `TestMission01_SchemaValidationBlocksInvalidArguments` | detected |
| M04 | Ignore mandatory audit failure (log instead of fail) | Audit persistence precedes dispatch | `TestMission01_MandatoryAuditFailureBlocksDispatch` | detected |
| M05 | Allow silent trust overwrite (`if false && …`) | No silent trust replacement | `TestEnroll_RefusesSilentOverwriteAndInvalidFingerprint` | detected |
| M06 | Trust any fingerprint (`if true`) | Trust requires exact fingerprint + profile | `TestStateMachine_TrustedExactFingerprintOnly` | detected |
| M07 | Accept duplicate tool names (`false && dup`) | Catalog duplicates rejected, prior snapshot kept | `TestPublish_DuplicateNamesRejectedAndPriorSnapshotRetained` | detected |
| M08 | Constant server id in fingerprints | Fingerprints bound to configured server identity | `TestCompute_MaterialChangesDetected` | detected |

Raw output: `.tools/evidence/mutation.log` (build artifact, not committed).

## 2. Notes on honesty

- M03, M04 require `internal/gateway` changes to compile, and the targeted tests live in
  `tests/integration`; the harness builds the whole tree first, so a compile failure would be
  reported as "not counted" rather than as a detection.
- M07's mutation only disables the duplicate check inside `Publish`; the harness confirmed the
  catalog test still catches it (duplicate names would otherwise produce a second entry and break
  the deterministic-ordering assertion).
- The prior mission's six mutations are a subset in spirit (M01, M02, M04, M05, M06, M07); the
  harness re-implements them against the Mission 01 code rather than reusing old copies, because
  the code moved.

## 3. Limits

- Mutation testing samples the test suite's sensitivity; it does not prove completeness.
- No mutation survived, which means these specific invariants are covered — not that every
  invariant is.
