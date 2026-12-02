# Root Cause Tracing

Adapted from Jesse Vincent's `systematic-debugging/root-cause-tracing.md` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Core Principle

When a bug manifests deep in a call stack (wrong working directory, unexpected denied path, corrupted state, panicking goroutine), do not patch only the symptom site. Trace backward through the call chain to find the original trigger, fix at the source, and reinforce intermediate boundaries.

## Tracing Procedure

1. **Observe the exact symptom:** capture the full error chain, stack trace (`runtime/debug.Stack()` or panic trace), and failing boundary state.
2. **Identify the immediate call site:** inspect exact arguments passed into the failing function or syscall.
3. **Walk callers upward:** determine where each invalid, empty, unnormalized, or unsynchronized value originated.
4. **Stop only at the origin:** distinguish the first place invalid data was produced (config parse, missing validation, race, zero-value struct) from downstream victims.
5. **Fix at the source and harden boundaries:** repair the origin and add explicit boundary checks so future callers cannot re-trigger the same defect.

## Test-Pollution Bisection (Go / General)

When a test suite fails only when multiple tests run together (shared temp directory, environment variable mutation, global state, leaked goroutine):
- Run the failing test in isolation (`go test -run TestName -count=1 ./pkg/...`) to distinguish standalone bugs from cross-test pollution.
- Bisect the package tests by running subsets (or `-shuffle=on`) until the polluting test is identified.
- Never run unreviewed shell scripts from external repositories to bisect tests; use native test runner filters.

## Instrumentation Rules

- Log *before* the failing operation, not only after it fails.
- Capture redacted context only (paths, normalized state, goroutine/session IDs) — never dump credentials, tokens, or private keys.
- Remove temporary debug instrumentation before finishing.
