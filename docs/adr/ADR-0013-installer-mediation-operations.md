# ADR-0013 — Two Mediated Installer Operations, No Shell

- Status: Accepted (Mission 02)
- Date: 2026-12-01

## Context

"Installer interception" can mean anything from wrapping a shell command to kernel-level process
mediation. Mission 02 can only reliably constrain operations it constructs itself from verified
inputs. npm and pip have different integrity models and script behavior.

## Decision

1. Mediate exactly two operations: `npm ci` with a verified lockfile, and `pip install` with a
   hash-pinned, wheel-only requirements file (`--require-hashes --no-deps --only-binary=:all:`).
2. Derive argv from the validated plan and compiled policy; never accept caller-supplied arguments
   and never use a shell.
3. Require: strict plan validation against the current policy, explicit `--confirm`, exact plan
   digest, verified artifact store, matching install-input digest, configured journal, and successful
   pre-dispatch + dispatch audit appends. Any failure denies before spawn.
4. Bound lifetime, environment (allowlist), and output (64 KiB tails); record distinct
   timeout/cancel/unknown outcomes.
5. Add `--ignore-scripts` to npm when policy forbids scripts; document that this does not prevent
   later package code execution.

## Consequences

- Enforcement is narrow but testable; denied paths provably invoke no executor.
- Yarn/pnpm/poetry/uv, editable installs, sdists and arbitrary package managers are unsupported and
  must not be presented as covered.
- Real package-manager execution remains a Mission 03 acceptance item.
- The mediated child still runs with the invoking user's authority; OS confinement is out of scope.
