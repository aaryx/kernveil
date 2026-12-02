---
name: systematic-debugging
description: "Use when encountering any bug, test failure, race, hang, or unexpected behavior before proposing fixes; enforces root-cause investigation, single-hypothesis testing, and architectural escalation."
license: MIT
metadata:
  version: "pinned-kernveil.1"
  domains: "L I"
---

# Systematic Debugging

Adapted from Jesse Vincent's `systematic-debugging` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Activation Triggers

Use when encountering:
- Unit, integration, fuzz, or race test failures.
- Unexpected runtime behavior, hangs, deadlocks, goroutine leaks, or policy/enforcement mismatches.
- Build or CI failures, or multi-component pipeline bugs.

Do not use for:
- Routine greenfield feature design where no defect exists (use `kernveil-architecture` and `test-driven-development`).

## Core Principle

**Always establish root cause before attempting fixes.** Symptom patches mask underlying invariants and introduce regressions. Explicit user instructions and task scope always govern; when the user asks only for triage or diagnosis, stop at root-cause evidence rather than editing code.

## The Four Phases

Complete each phase in order before proceeding to the next.

### Phase 1: Root Cause Investigation
1. **Read full error messages, exit codes, and stack traces.** Never skim past wrapped causes or line numbers.
2. **Reproduce deterministically.** Record exact command, inputs, OS/kernel/toolchain environment, and failure output. If non-deterministic (race, timing, environment), isolate scheduling or I/O factors rather than guessing.
3. **Inspect recent changes.** Review `git diff`, recent commits, config changes, and dependency/environment drift.
4. **Instrument component boundaries.** In multi-layer flows (CLI -> MCP gateway -> policy engine -> sandbox -> audit store), log redacted boundary inputs/outputs once to prove *which* layer diverges before changing code.
5. **Trace data flow backward.** See [root-cause-tracing.md](root-cause-tracing.md) to trace malformed or unexpected values back to their origin.

### Phase 2: Pattern Analysis
1. **Compare with known-working code** in the same repository.
2. **Read authoritative references completely** rather than skimming or extrapolating API semantics.
3. **Enumerate every difference** between working and failing paths, including environment variables, permissions, file descriptors, and synchronization.

### Phase 3: Single-Hypothesis Testing
1. **State one falsifiable hypothesis:** "X fails because Y."
2. **Test minimally:** change one variable at a time.
3. **Evaluate evidence:** if the hypothesis is disproved, revert the probe and form a new hypothesis — never stack speculative edits.

### Phase 4: Minimal Fix and Verification
1. **Write a failing reproduction test first** (see `test-driven-development`).
2. **Implement the smallest root-cause fix** without bundling unrelated refactors.
3. **Add defense-in-depth** across layers where appropriate (see [defense-in-depth.md](defense-in-depth.md)).
4. **Replace flaky sleeps with condition-based synchronization** (see [condition-based-waiting.md](condition-based-waiting.md)).
5. **Verify freshly** (see `verification-before-completion`): run the failing test and the full relevant test suite (including `-race` where supported).
6. **Three-fix escalation gate:** If 3 fix attempts fail or each fix exposes a new failure elsewhere, STOP and question the underlying design or ownership model with the user before attempting fix #4.

## Supporting Guides

- [root-cause-tracing.md](root-cause-tracing.md) — Tracing defects backward through call stacks to the original trigger.
- [defense-in-depth.md](defense-in-depth.md) — Layered boundary validation after root cause is proven.
- [condition-based-waiting.md](condition-based-waiting.md) — Eliminating arbitrary `time.Sleep` waits in concurrent tests.

## Common Mistakes

- Proposing a fix before reproducing or reading the full stack trace.
- Applying multiple speculative changes simultaneously, making it impossible to identify what changed behavior.
- Silencing a failing test or widening a timeout instead of fixing synchronization or resource cleanup.
- Logging secrets or raw credentials during diagnostic instrumentation.

## Explicit Limitations

- Some kernel, WSL2, or hardware timing bugs cannot be reproduced on a different host OS; document environment constraints honestly rather than fabricating reproduction.
- This skill grants no permission to execute untrusted binaries, download scripts, or bypass security controls while debugging.

## Acceptance Criteria

- Root cause is supported by concrete reproduction evidence (command, input, observed failure).
- Fix is backed by a retained regression test that failed before the fix and passes after.
- No speculative diagnostic logs or secret leaks remain after resolution.
