---
name: differential-review
description: "Performs security-focused differential review of code changes, PRs, and commits using git history regression checks, caller blast-radius analysis, test-coverage elevation, and concrete attacker modeling."
license: CC-BY-SA-4.0
metadata:
  version: "pinned-kernveil.1"
  domains: "C I L"
---

# Differential Security Review

Adapted from Trail of Bits' `differential-review` (CC-BY-SA-4.0). See `ATTRIBUTION.md` and `LICENSE`.

## Activation Triggers

Use when:
- Reviewing a PR, commit range, or diff touching security-critical code (policy evaluation, authorization, MCP mediation, sandboxing, filesystem recovery, supply-chain verification, cryptography, audit storage, CLI/config parsing, or CI workflows).
- Verifying whether a change reintroduces a previously fixed vulnerability or weakens defense-in-depth.
- Assessing blast radius (callers affected) and missing test coverage for modified code.

Do not use for:
- Greenfield architecture design with no baseline commit (use `kernveil-architecture`).
- Pure documentation or formatting changes with verified zero behavioral diff.

## Core Principles

1. **Risk-First, Not Size-First:** Small diffs frequently introduce critical authorization or parsing regressions. Classify files by security boundary risk, never by line count.
2. **Evidence-Based:** Every finding cites exact file paths, line numbers, relevant baseline commit history (`git blame`/`git log`), concrete preconditions, and exploit sequence.
3. **Adaptive Scope:** Scale depth to codebase size (`SMALL <20 files` deep, `MEDIUM 20–200` focused 1-hop callers, `LARGE 200+` surgical critical paths) and state exact coverage boundaries honestly.
4. **Honest Limitations:** Report unreviewed files, skipped transitive dependencies, and runtime checks not executed. Never imply full audit certification from a diff review.

## Risk Classification Triggers

| Risk Level | Triggers |
|---|---|
| **HIGH** | Policy/authorization logic, default-deny or fail-closed changes, authentication/identity, cryptography/hashing, audit durability, OS isolation/sandboxing, subprocess execution, path resolution, network/DNS/TLS handling, package admission, validation removal, CI/release workflow permissions |
| **MEDIUM** | State transitions, concurrency/locking, configuration parsing, public CLI/API changes, error handling |
| **LOW** | Comments, pure formatting, isolated test-only helpers (unless weakening security assertions!) |

## Workflow Overview

1. **Pre-Analysis & Triage** -> Identify baseline invariants, risk-classify all changed files, and check for immediate red flags (see [methodology.md](methodology.md)).
2. **Changed-Code & Regression Analysis** -> Compare before/after semantics and inspect `git blame`/`git log -S` for any removed validation, error check, or security fix.
3. **Test Coverage Elevation** -> Map modified functions to tests; modified validation or authorization with unchanged tests automatically elevates to **HIGH RISK**.
4. **Blast Radius Quantification** -> Count direct and transitive callers across the workspace to prioritize P0/P1 analysis.
5. **Adversarial Exploit Modeling** -> For HIGH-risk changes, construct concrete attacker models, entry points, and step-by-step exploit scenarios (see [adversarial.md](adversarial.md)).
6. **Structured Findings Report** -> Deliver actionable findings with location, precondition, exploit path, blast radius, coverage gap, and concrete remediation. Write persistent reports only to an explicit workspace path requested or approved by the user (never Desktop or home config directories).

## Immediate Escalation Red Flags

- Any removed check originating from a prior security, bugfix, or CVE commit.
- A fail-closed error branch changed to fail-open, fallback default-allow, or ignored error (`_ = ...`).
- Validation moved or removed without proven equivalent enforcement on every caller path.
- Weakened test assertions, skipped negative security tests, or loosened policy precedence.
- New subprocess invocation, file open, network dial, or parser handling untrusted input without bounds.

## Supporting Documentation

- [methodology.md](methodology.md) — Detailed Phases 0–4 workflow (triage, git-history regression checks, test-coverage elevation, blast radius, deep flow tracing).
- [adversarial.md](adversarial.md) — Phase 5 attacker modeling, exploitability rating, and finding template.

## Common Mistakes

- Treating a "refactor-only" PR as low risk without proving enforcement equivalence.
- Reviewing only the `+` lines and missing removed `-` validation or error checks.
- Writing generic speculative warnings ("might be vulnerable") instead of tracing concrete reachability and preconditions.
- Missing test-diff regressions where a negative security test was weakened to make a broken change pass.

## Explicit Limitations

- Differential review assesses the changed surface and its callers relative to baseline; it cannot prove the baseline itself was vulnerability-free.
- Static diff analysis does not replace executing `go test -race`, fuzzing, or native Linux isolation probes.
- This skill grants no permission to modify git history, push commits, or write files outside the workspace.

## Acceptance Criteria

- Every HIGH-risk changed file has explicit before/after analysis, regression history check (when Git history exists), caller blast-radius count, and test-coverage verification.
- Every finding includes exact location, precondition, concrete attack path, impact, and remediation.
- Unreviewed scope and runtime verification gaps are explicitly disclosed.
