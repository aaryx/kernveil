---
name: kernveil-adversarial-testing
description: "Design and execute Go adversarial security testing for KERNVEIL: native testing.F fuzzing, race detection, deterministic fault injection, security mutation testing, negative security tests, and protocol conformance."
metadata:
  version: "1.1.0"
  domains: "I C L"
---

# kernveil-adversarial-testing

## Purpose and Scope

Provide concrete engineering guidance for security-driven testing in Go — native fuzzing, race/concurrency testing, deterministic fault injection, mutation testing, negative security tests, and protocol conformance fixtures — producing independent, verifiable evidence for every security claim without prematurely selecting external test libraries before Mission 00.

## Activation Triggers

Use when:
- Designing Go native fuzz harnesses (`testing.F`), negative security test suites, deterministic fault-injection harnesses, or mutation-testing checks.
- Planning protocol conformance tests, concurrency/race/leak stress tests, or invariant-to-evidence matrices.

Do not use alone for:
- Property-based testing strategy/generator design (pair with `property-based-testing`).
- Red-Green-Refactor workflow discipline (pair with `test-driven-development`).
- Completion evidence gate before reporting results (pair with `verification-before-completion`).

## Engineering Guidance

### 1. Invariant-to-Evidence Mapping and Negative Security Testing
- **Every security invariant requires BOTH positive (valid/authorized) and negative (malicious/malformed/unauthorized) tests** with an **independent oracle** (never assert against a value computed by the same implementation under test).
- Structure negative security test tables explicitly by bypass class:
  - Authorization: missing policy, conflicting allow+deny rules, unknown principal, replayed/expired/mutated approval, high risk score vs hard deny.
  - Parsing/Protocol: duplicate JSON keys, oversized frames, deep nesting, invalid UTF-8, NUL bytes, trailing garbage, pre-init MCP calls, colliding request IDs.
  - Filesystem/Subprocess: `..` traversal, sibling prefix (`/root-evil`), symlink/hardlink swaps, option injection (`--flag` / `-x`), inherited FD probes.
  - Supply chain & Audit: private-registry `404`/`503` (must not fall back), digest mismatch, forged provenance SAN, 1-bit audit flip, truncation.
- **Deterministic fixtures:** inject fake clocks, deterministic seeded RNG (only in non-crypto test fixtures!), local `httptest` servers, and `t.TempDir()`. Never rely on ambient host credentials, live public internet endpoints, or `time.Sleep` timing guesses (`systematic-debugging/condition-based-waiting.md`).

### 2. Go Native Fuzzing (`testing.F`)
- Fuzz every untrusted-input boundary: JSON-RPC/MCP framers, JSON Schema validators, canonicalizers (RFC 8785), policy parsers/evaluators, npm/PyPI package name/version normalizers, lockfile parsers, archive extractors, and path validators.
- **Fuzz harness requirements:**
  - Seed realistic valid, boundary, and adversarial inputs via `f.Add(...)`; commit minimized regression corpora under `testdata/fuzz/<FuzzName>/` (so normal `go test ./...` runs every regression seed deterministically!).
  - **Assert security invariants, not just "no panic":** assert determinism (`eval(x) == eval(x)`), canonical round-trip stability, fail-closed deny on parse error, no privilege escalation, and bounded memory/output size.
  - Keep each fuzz iteration stateless and fast (no disk leaks, no network calls, no cross-iteration global mutation); always bound fuzzing runtime (`-fuzztime=30s`, `-fuzzminimizetime=10s`) and memory.
  - Supported Go fuzz corpus types are primitives (`string`, `[]byte`, ints, uints, floats, `bool`); construct structured inputs deterministically from bytes or pair with a reviewed PBT library (e.g., `pgregory.net/rapid` if approved in Mission 00).

### 3. Race Detection and Concurrency Stress Testing
- Run `go test -race -count=1 ./...` on every package touching shared state, channels, policy reloads, session tables, audit writers, or subprocess supervision.
- Exercise cancellation and scheduling boundaries using explicit barriers/channels or `testing/synctest` (Go 1.25+) instead of sleeps.
- Remember: **a passing `-race` run only certifies observed interleavings**, not mathematical race-freedom; pair with `golang-concurrency` ownership review and goroutine-leak checks.

### 4. Deterministic Fault Injection
- Define narrow fault-injectable interfaces for storage, I/O, network, registry, and process boundaries, and systematically inject:
  - Short reads/writes (`io.ErrShortWrite`), `ENOSPC` (disk full), `EPIPE` (broken pipe), `EACCES`, read-only filesystem, partial/corrupted files.
  - Network timeouts, connection reset mid-body, HTTP `404`/`429`/`500`/`503`, slowloris stalled peers, malformed TLS/redirects.
  - Unavailable kernel isolation primitives (simulated missing Landlock/seccomp/cgroup for unit logic, PLUS real-kernel probes on target Linux/WSL2 hosts!).
  - Audit commit failure, crash mid-rollback, supervisor death mid-subprocess.
- Assert on EVERY injected fault: fail-closed denial, zero leaked goroutines/FDs/temp files, zero silent state corruption, and accurate partial-state reporting.

### 5. Targeted Security Mutation Testing
- Mutate isolated temporary copies of security-critical logic (never leave mutated production code behind!) to prove tests actually catch subtle regressions:
  - Flip `ALLOW`/`DENY` precedence or default-deny fallback.
  - Skip digest comparison, signature verification, or `Origin`/`Host` check.
  - Remove `os.Root` / `O_NOFOLLOW` containment or private-registry no-fallback check.
  - Drop an error check (`err != nil` -> `false`) or remove `fsync`/audit-before-effect ordering.
- Classify surviving mutants honestly: either **equivalent mutant** (documented why) or **weak test** (add failing test to kill it).

## Security Invariants

- Skipped, unsupported, or unavailable checks (e.g., `-race` without CGO, Linux sandbox probes on Windows host) MUST be reported as `SKIPPED` or `NOT RUN`, **never `PASS`**.
- Mocks and cross-compilation never substantiate real OS kernel isolation or real protocol interoperability.
- No tests may contact live production services or access user credentials.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Fuzz test that only checks "did not panic" | Silent policy bypass or privilege escalation passes fuzzing cleanly | Assert explicit determinism, canonicalization, and fail-closed invariants |
| Marking Windows unit tests of sandbox config as "Linux isolation verified" | Mocked config does not test kernel Landlock/seccomp/namespace enforcement | Separate unit tests from real-kernel Linux/WSL2 execution evidence |
| Using `time.Sleep` in fault/cancellation tests | Flakes in CI and misses narrow race windows | Use channels, barriers, fake clocks, or `testing/synctest` |
| Leaving fuzz-generated crashing corpora uncommitted | Bug can regress silently in future commits | Minimize and commit under `testdata/fuzz/` so `go test` replays it forever |
| Mutating code without checking negative-test coverage | Tests pass on happy path even when security guard is deleted | Verify every security guard has at least one negative test that fails when removed |

## Required Verification Procedures

Produce an invariant-to-evidence matrix listing:
`Invariant ID | Test Layer (Unit/Fuzz/PBT/Race/Fault/Real-Kernel) | Exact Command | Host Platform/Kernel | Actual Result (PASS/FAIL/NOT RUN) | Limitations`.

## Explicit Limitations

- Does not select third-party Go PBT or mutation-testing frameworks prior to Mission 00.
- In Pre-00.1 there is no Go product code yet; this skill governs future Mission 00+ tests and informs synthetic skill evaluations.

## Authoritative References

- [Go Fuzzing Documentation](https://go.dev/doc/security/fuzz/)
- [Go Race Detector](https://go.dev/doc/articles/race_detector)
- [flyingmutant/rapid](https://github.com/flyingmutant/rapid) (`pkg.go.dev/pgregory.net/rapid`)
- [NIST SSDF (SP 800-218)](https://csrc.nist.gov/projects/ssdf)

## Acceptance Criteria

- Every security invariant maps to at least one positive test and one negative/adversarial test with an independent oracle.
- Every untrusted-input parser/evaluator has a bounded `testing.F` fuzz target with committed regression seeds.
- Fault-injection and `-race` tests verify fail-closed behavior and clean resource teardown, with platform gaps honestly reported.
