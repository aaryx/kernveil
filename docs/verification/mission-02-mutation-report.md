# Mission 02 — Security Mutation Report

Harness: `scripts/dev/mission02-mutation-tests.ps1`. Each mutation is applied to an isolated
temporary copy (internal, cmd, tests, testdata, go.mod), formatted, compiled, and attacked with one
targeted test. A mutation counts as detected only when it **compiles** and the targeted test
**fails**. The workspace is never modified; the temp tree is deleted in `finally`.

Result: **applied 10 / compiled 10 / detected 10**.

| # | Mutation | Invariant | Targeted test | Detected |
| --- | --- | --- | --- | --- |
| 1 | `case verifiedArtifacts < 0` (never true) | Required artifact digest verification cannot be bypassed | `TestArtifactDigestAndProvenanceRequirements` | YES |
| 2 | Skip explicit deny check | An explicit package denial cannot be overridden by allowlist | `TestDenyPrecedenceAndAllowlistCannotBypass` | YES |
| 3 | Skip `!MetadataPresent` failure | Missing registry metadata cannot become an allow | `TestMetadataFreshnessAndAvailability` | YES |
| 4 | Skip `require_provenance` block | Required provenance cannot be skipped | `TestArtifactDigestAndProvenanceRequirements` | YES |
| 5 | Disable expiry comparison | Expired plan cannot authorize installation | `TestPlanExpiryAndPolicyBinding` | YES |
| 6 | `return ErrPlanModified` → `return nil` (both checks) | Modified plan cannot authorize installation | `TestPlanRoundTripAndIntegrity` | YES |
| 7 | Disable input-digest comparison | Installer input bytes must match the plan | `TestMediatorRejectsChangedInstallInput` | YES |
| 8 | Disable confirmation guard | Denied installation must not invoke the installer | `TestMediatorDeniesWithoutConfirmationAndDoesNotDispatch` | YES |
| 9 | Allow every dependency source | Unapproved dependency sources fail closed | `TestDependencyGraphPolicies` | YES |
| 10 | Ignore store re-verification error | Modified/missing stored artifact cannot be installed | `TestMediatorRequiresAuditAndVerifiedArtifacts` | YES |

## Investigated equivalent mutations

Two candidate mutations were **not** counted and are documented rather than hidden:

1. Removing only `if m.Journal == nil` from the mediator still denies, because
   `audit.Journal.Append` rejects a nil receiver. The invariant is enforced twice; a single guard
   removal does not change behavior.
2. Removing only the plan-digest comparison still denies, because the `plan_id` binding check
   recomputes and compares the same digest. Also defense in depth.

Mutation 6 was therefore changed to neutralize both integrity checks, and mutation 7 replaced the
nil-journal target, so the recorded set contains no redundant mutations.

## Preserved Mission 01 mutations

`scripts/dev/mission01-mutation-tests.ps1` was re-run after Mission 02 changes:
**8/8 applied, compiled and detected** (global trust requirement, rule trust binding, schema gate,
mandatory audit fail-open, silent trust overwrite, exact fingerprint match, duplicate tool
rejection, server identity binding).
