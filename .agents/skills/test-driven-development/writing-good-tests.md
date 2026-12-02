# Writing Good Tests

Adapted from Jesse Vincent's `test-driven-development/writing-good-tests.md` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Overview

A test exists to catch a specific break. Two principles govern every test:
1. **Every test names the break it catches.**
2. **Every test exercises the real thing.**

## Principle 1: Name the Break

Before writing the test body, answer: **what production change should make this test fail — and is that change a bug or an intentional decision?**

- **Derive expectations independently.** Use literal `want` values and hand-checked fixtures in table-driven tests. Never compute `want` using the function or helper under test — shared bugs pass both sides.
- **Avoid change detectors.** Asserting exact internal constant values, private struct fields, or brittle prose strings breaks on legitimate refactoring while missing real behavioral bugs. Assert observable behavior (e.g., "the 6th retry never executes", "malformed JSON returns JSON-RPC `-32700`").
- **Test behavior, not source text.** Run scripts and binaries against controlled inputs and assert exit codes, stdout/stderr, and state changes instead of grepping source lines.
- **Test your boundary contract, not upstream libraries.** Verify how your code validates, normalizes, authorizes, and handles errors at its interfaces rather than re-testing standard library mechanics.

## Principle 2: Exercise the Real Thing

- **Mocks earn no assertions.** Asserting that a mock exists or returned what you hardcoded proves nothing about production code.
- **Mock at the narrowest boundary.** Keep parsing, policy evaluation, state transitions, and serialization real; double only slow, non-deterministic, or external I/O (network, clock, disk fault injection).
- **Make doubles strict and complete.** Fakes should assert expected arguments, call ordering, and return complete realistic structures (all documented fields), not permissive stubs that mask downstream nil/missing-field bugs.
- **Keep test-only hooks out of production APIs.** Lifecycle cleanup helpers belong in `_test.go` (`t.Cleanup`, `t.TempDir`), never as test-only methods on production types.
- **Switch to integration tests when mock setup dominates.** If test double setup exceeds the behavior under test, exercise the real components together.

## Pre-Completion Mental Mutation Check

Before finishing a test file, mentally mutate the production code and verify at least one test would fail for each realistic mutation:
- Inverted authorization or validation branch (`allow` <-> `deny`, `<` <-> `<=`).
- Removed error check or swallowed error return.
- Skipped hash/digest verification or path containment check.
- Zero, empty, nil, oversized, or malformed boundary input.
- Missing side effect or state transition (audit write, cleanup, goroutine exit).

Any mutation no test catches identifies either an untested behavior or a tautological test.
