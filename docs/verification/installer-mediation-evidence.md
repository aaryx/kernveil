# Installer Mediation Evidence

Package: `internal/installer`; CLI acceptance in `internal/cli/supply_acceptance_test.go`.
`go test -count=1 ./internal/installer` → **PASS**, 60.9% package-local coverage (the uncovered
portion is mostly the `os/exec` runner and OS error branches, deliberately exercised only through
injected executors).

## Tests executed

| Test | Property established |
| --- | --- |
| `TestMediatorDeniesWithoutConfirmationAndDoesNotDispatch` | `--confirm` absent → denial, zero executor calls |
| `TestMediatorDenialMatrixNeverDispatches` | no policy, policy mismatch, wrong plan digest, no store, missing artifact, no installer, no audit → each reason code, zero calls |
| `TestMediatorSuccessAuditsBeforeDispatch` | authorization and dispatch records exist before the executor runs; completion after |
| `TestMediatorRejectsTamperedExpiredAndPolicyMismatchedPlans` | modified, expired, other-policy plans denied |
| `TestMediatorRequiresAuditAndVerifiedArtifacts` | nil journal and unverified/missing artifacts denied |
| `TestMediatorRejectsChangedInstallInput` | lockfile substituted after planning → `INSTALL_DENIED_INPUT_CHANGED`, zero calls |
| `TestMediatorFailureTimeoutCancelAndPostVerify` | failed/timeout/canceled/unknown/post-verify-failed outcomes mapped distinctly |
| `TestMediatorPipArgumentsAndScriptPolicy` | exact pip arg vector; npm `--ignore-scripts` only when policy disallows scripts |
| `TestSupportedCommandMatrix` | only the two documented operations are mediated |
| CLI `TestCLISubprocessInstallRequiresConfirmation` | real subprocess exits 3 without `--confirm`; installer binary never invoked |
| CLI `TestCLIInstallPlanVerifyApplyDryRunAndSBOM` | plan → verify → dry-run arg preview → SBOM export from the same plan |

## Audit evidence observed

Success path writes, in order: `AUTHORIZED_PRE_DISPATCH` → `DISPATCHED` → `SUCCEEDED`, all with
`plan_id`, `plan_digest`, `policy_digest`, ecosystem, operation, artifact digests and installer
command/args. Denials write no authorization record and start no child.

## Mutation evidence

- M02-08 removes the confirmation guard → detected (denied install invoked the fake executor).
- M02-07 removes input-digest binding → detected.
- M02-10 ignores store re-verification failure → detected.
- An attempted mutation removing the nil-journal guard alone was **not** detected because
  `audit.Journal.Append` itself rejects a nil receiver: the invariant is enforced twice. This is
  recorded as an equivalent mutation, not a test gap.

## Limitations

- Real `npm ci` / `pip install` were **NOT RUN** against public registries; evidence uses injected
  executors and a subprocess CLI test that never dispatches a real installer.
- `OSRunner` is exercised indirectly only; no real package manager execution is claimed.
- Enforcement stops at the mediated invocation; see `docs/security/installer-enforcement-boundary.md`.
