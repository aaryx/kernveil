---
name: test-driven-development
description: "Use when implementing features, security controls, or bug fixes in Go; enforces Red-Green-Refactor, real-behavior assertions, independent oracles, and full-suite verification."
license: MIT
metadata:
  version: "pinned-kernveil.1"
  domains: "I L"
---

# Test-Driven Development (TDD)

Adapted from Jesse Vincent's `test-driven-development` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Activation Triggers

Use when:
- Implementing any new feature, policy rule, parser, protocol handler, or bug fix.
- Adding regression coverage for a discovered security vulnerability or race condition.

Exceptions (follow explicit user direction when granted):
- Throwaway exploratory spikes (discard before production implementation).
- Documentation-only or schema/metadata-only changes where automated unit tests do not apply (verify with the relevant validator instead).

## Core Principle

Write the failing test first. Watch it fail for the expected reason. Write the minimal implementation to pass. Refactor while keeping the full suite green. If you never saw the test fail against the missing behavior or bug, you have not proven the test catches the break.

## The Red-Green-Refactor Cycle

### 1. RED — Write One Focused Failing Test
- Test one observable behavior or security invariant (split tests whose name contains "and").
- Derive expected outputs independently (hand-checked literals or golden fixtures, never computed by the code under test).
- Prefer real components over mocks; mock only slow, external, or fault-injected boundaries (see [writing-good-tests.md](writing-good-tests.md)).
- For security controls, always pair positive (authorized/valid) tests with negative (denied/malformed/tampered) tests.

### 2. Verify RED — Watch It Fail Correctly
- Run the targeted test (`go test -v -run TestName ./pkg/...`).
- Confirm it fails *because the behavior is missing or buggy*, not because of a syntax error, typo, or broken fixture setup.
- If the test passes immediately, it is either testing already-existing behavior or asserting a tautology — fix the test before writing production code.

### 3. GREEN — Minimal Implementation
- Write the simplest correct, secure code that satisfies the test and project security invariants.
- Do not add speculative abstractions, unrequested options, or unrelated refactors during GREEN.

### 4. Verify GREEN — Watch the Suite Pass
- Run the targeted test, then run the full relevant package/repository test suite (e.g., `go test -race ./...` where supported).
- Any unrelated failure observed in the run must be reported explicitly by name — never omit a failing test from a report.

### 5. REFACTOR — Clean Up Under Green Tests
- Improve clarity, naming, helper extraction, and error handling only after tests are green.
- Re-run tests after refactoring to prove no behavioral drift.

## Supporting Reference

- [writing-good-tests.md](writing-good-tests.md) — Rules for naming the break a test catches, avoiding mock-only assertions, independent oracles, and the pre-completion mutation check.

## Common Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Writing tests after implementation | Biased toward what code happens to do; misses edge cases and never proves the test can fail | Write test first, observe expected failure, then implement |
| Mirror assertions (`want := helper(x); got := helper(x)`) | Shared bug passes both sides | Use hand-checked literal expectations or independent oracles |
| Asserting on mocks instead of real behavior | Proves only that mock was configured, not that production logic works | Exercise real code; double only external boundaries |
| Running only one test file before claiming done | Misses regressions in callers and integration tests | Run full relevant test suite and report any failures honestly |

## Explicit Limitations

- TDD verifies specified behavior and regressions; it does not replace adversarial fuzzing, property-based testing, or real-kernel OS containment probes (`kernveil-adversarial-testing`, `property-based-testing`, `kernveil-sandbox-engineering`).
- In Mission Pre-00 / Pre-00.1 (no Go product code), TDD applies to skill utilities and future Mission 00+ Go code; do not initialize `go.mod` prematurely.

## Acceptance Criteria

- Every new production behavior or bug fix has a corresponding test observed failing before the change and passing after.
- Negative/error/deny paths are explicitly asserted alongside happy paths.
- Full relevant suite passes cleanly with fresh verification output (`verification-before-completion`).
