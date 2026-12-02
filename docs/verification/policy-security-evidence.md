# Policy Security Evidence (Mission 01)

Components: `internal/policy`, `internal/config` (`Validate`, `ValidateConflicts`,
`validateRuleSemantics`). Platform: Windows AMD64.

## 1. Evaluation model

Order (unchanged from Mission 00, extended):

1. Unknown/empty operation → `DENY`.
2. Missing `server_id`/`tool_name` → `DENY`.
3. Global `trust.required` and unrecognized trust states → `DENY`.
4. Any matching `DENY` → `DENY` (`POLICY_EXPLICIT_DENY`).
5. Any matching `REQUIRE_APPROVAL` → `DENY` (unsupported, fail closed).
6. Any matching `ALLOW` → `ALLOW` (`POLICY_EXPLICIT_ALLOW`).
7. Otherwise → `DENY` (reason refined to `POLICY_TRUST_REQUIRED` or
   `POLICY_FINGERPRINT_MISMATCH` when a rule failed only on those dimensions; argument failures
   keep the historical `POLICY_DEFAULT_DENY` code with the rule in `FailedRules`).

Matching dimensions: `server_id`, `operation`, `capability`, `tool_pattern` (exact, `*`, or
prefix `x*`), `require_trust`, `tool_fingerprint`, `arg_constraints`.

## 2. Argument constraint semantics (documented precisely)

`arg_constraints` describes **the condition under which the rule applies**. The same matcher is
used for every effect, which means the meaning differs by effect:

| Field | ALLOW rule | DENY rule |
| --- | --- | --- |
| `required_keys` | call must contain all keys | matches when all keys are present |
| `present_keys` | at least one key present | matches when at least one is present |
| `exact` / `enums` | value must equal / be in set | matches when value equals / is in set |
| `contains` | value must contain one substring | matches when value contains it |
| `prefixes` | value must start with one prefix | matches when it does |
| `number_ranges` / `string_lengths` | value must be inside | matches when inside |
| `denied_keys` | key must be absent | **inverted — rejected at compile time** |
| `denied_substrings` | value must not contain | **inverted — rejected at compile time** |
| `allowed_keys_only` | no other keys | **inverted — rejected at compile time** |

### Defect D-01-07 (found and fixed in this mission)

The benchmark rule `{effect: DENY, denied_substrings: {path: [".env"]}}` matched a call whose path
did **not** contain `.env`, because "constraints satisfied" is the match condition for DENY too.
The shipped example config avoided this by using `contains` (positive matcher), so runtime
behaviour was correct for documented configs — but the trap was silent.

Fix: `validateRuleSemantics` rejects DENY rules using `denied_keys`, `denied_substrings`, or
`allowed_keys_only`, with an error explaining the inversion and the positive matchers to use.
Regression: `TestDenyRuleRejectsInvertedConstraints`, `TestDenyRuleAllowsPositiveMatchers`.
This is a fail-closed configuration error, not a silent reinterpretation.

## 3. Trust and fingerprint binding

- `require_trust: true` matches only `TrustState == TRUSTED`.
- `tool_fingerprint` requires `require_trust: true` at compile time (a digest bind alone is not
  trust) and compares case-insensitively against the **catalog** fingerprint.
- Global `trust.required: true` denies any action whose trust state is empty or `UNKNOWN`.
- Unrecognized trust-state strings fail closed (`POLICY_TRUST_STATE_INVALID`).

## 4. Reason codes (stable)

`POLICY_ALLOW`, `POLICY_DEFAULT_DENY`, `POLICY_EXPLICIT_DENY`, `POLICY_TRUST_REQUIRED`,
`POLICY_FINGERPRINT_MISMATCH`, `POLICY_TRUST_STATE_INVALID`, `APPROVAL_UNSUPPORTED_FAIL_CLOSED`,
`UNKNOWN_OPERATION`, `INVALID_ACTION_CONTEXT`, `POLICY_ARGUMENT_CONSTRAINT_FAILED`,
`MONITOR_WOULD_DENY`, `MONITOR_APPROVAL_UNSUPPORTED`.

## 5. Simulation

`kernveil policy simulate` and `policy.Engine.Simulate` mark `Decision.Simulated = true` and prefix
the explanation with `[SIMULATION — no action dispatched]`. Simulation never writes audit records
and cannot be used as an authorization token (the gateway does not accept a decision object from
outside its own evaluation).

## 6. Tests and results

| Area | Test | Result |
| --- | --- | --- |
| Precedence, determinism, permutation invariance | `TestEngine_EvaluatePrecedenceAndDeterminism`, `TestEngine_RulePermutationInvarianceAndMonitorMode` | PASS |
| Concurrent evaluation determinism | `TestEngine_ConcurrentDeterminism` | PASS (`-race`) |
| Global trust requirement | `TestGlobalTrustRequirement` | PASS |
| Rule-level trust + fingerprint | `TestTrustAndFingerprintBinding` | PASS |
| Unknown trust state | `TestUnknownTrustStateFailsClosed` | PASS |
| Typed argument rules | `TestTypedArgumentRules` | PASS |
| DENY constraint inversion | `TestDenyRuleRejectsInvertedConstraints` | PASS |
| Conflict detection | `TestConflictValidation` | PASS |
| Simulation marker | `TestSimulationIsMarkedAndDoesNotAuthorize`, `TestCLI_PolicySimulateMarksSimulationAndDeniesUntrusted` | PASS |
| Never allow untrusted under mutation | `FuzzPolicyTrustNeverAllowsUntrusted` (1,113,821 execs) | PASS |
| No unauthorized allow from arbitrary input | `FuzzPolicyEvaluate` (1,585,899 execs) | PASS |
| Mutation M01/M02 | trust requirement and rule binding removed | both detected |

## 7. Remaining gaps

- No temporal/rate-based rules (not required by Mission 01).
- `MONITOR` mode still dispatches denied calls by design; it is non-blocking by definition and
  produces `MONITOR_WOULD_DENY` evidence.
- Argument constraints are per-rule and stateless; there is no cross-argument relational logic
  (e.g. "path must be under cwd derived from another field"). Unsupported, documented.
