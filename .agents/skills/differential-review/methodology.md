# Differential Review Methodology (Phases 0–4)

Adapted from Trail of Bits' `differential-review/methodology.md` (CC-BY-SA-4.0). See `ATTRIBUTION.md` and `LICENSE`.

## Pre-Analysis: Baseline Invariants

Before judging a diff, establish what the baseline code guaranteed:
- Security invariants (default-deny, fail-closed, canonical normalization before policy evaluation, durable audit before new protected effects, OS containment vs advisory checks).
- Trust boundaries (untrusted agent inputs, MCP server responses, registry metadata, filesystem targets, subprocesses).
- Existing validation layers and caller assumptions.

## Phase 0: Intake and Triage

Inspect the exact change set (`git diff <base>..<head> --stat` and `--name-only`) and classify every touched file as HIGH, MEDIUM, or LOW risk based on security boundary impact, not diff size. Inspect test file diffs specifically for weakened negative assertions or removed security tests.

## Phase 1: Changed-Code and Git-History Analysis

For every HIGH and MEDIUM file:
1. Read both the baseline and modified implementations in full context (not just 3 diff context lines).
2. For any removed or relaxed check, error return, lock, or bound, inspect git history (`git log -S "<pattern>" --oneline` / `git blame`) when a Git repository exists:
   - Removing code introduced by a security/bugfix commit is an immediate **CRITICAL** red flag.
   - Reintroducing a previously removed vulnerable pattern is a **REGRESSION**.
3. Check Go/KERNVEIL-specific diff hazards:
   - Error checks dropped (`_ = ...`), `%w` leaking internals across public boundaries, or error branch flipping from deny to allow.
   - Policy precedence or conflict resolution order altered.
   - Mutex/lock scope changed, goroutine spawned without join/cancel, or shared map/slice aliased across goroutines.
   - Path handling regressed from retained handle/`os.Root` to lexical `filepath.Clean`/`strings.HasPrefix`.
   - Subprocess `exec.Command` arguments, env allowlist, FD inheritance, or timeout/reaping weakened.
   - Digest/signature/provenance check bypassed, skipped on empty key, or conflated with advisory score.

## Phase 2: Test Coverage Elevation

Compare modified production symbols against test diffs:
- New security-relevant function with no tests -> elevate to **HIGH RISK**.
- Modified validation/policy/parser with unchanged tests -> elevate to **HIGH RISK**.
- Modified negative security test weakened to accept broader inputs -> **CRITICAL** finding until explained and corrected.

## Phase 3: Blast Radius Quantification

Search all callers of every modified function, interface, or struct field (`rg` / `grep` across workspace):
- 1–5 callers: LOW blast radius.
- 6–20 callers: MEDIUM blast radius.
- 21–50 callers: HIGH blast radius.
- 50+ callers or shared security boundary entry point: CRITICAL blast radius.

Prioritize **HIGH risk + CRITICAL/HIGH blast radius** as P0 (deep caller and transitive flow tracing).

## Phase 4: Deep Context Tracing

For every P0/P1 function:
1. Trace entry preconditions, untrusted inputs, state reads/writes, external calls (OS, network, storage, subprocess), and error/cleanup paths.
2. Verify every caller still satisfies modified preconditions and handles new error returns fail-closed.
3. Verify no cross-cutting defense-in-depth invariant was silently broken in one caller while remaining intact in others.

Proceed to [adversarial.md](adversarial.md) for HIGH-risk changes.
