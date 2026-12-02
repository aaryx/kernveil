---
name: kernveil-architecture
description: "Review KERNVEIL security architecture, zero-trust boundaries, STRIDE threat models, capability-based authorization, deterministic default-deny policy conflict resolution, and modular architecture before implementation."
metadata:
  version: "1.1.0"
  domains: "C H L"
---

# kernveil-architecture

## Purpose and Scope

Translate KERNVEIL requirements into testable security architecture contracts, trust-boundary maps, STRIDE threat models, and deterministic authorization state machines — without prematurely selecting Mission 00 frameworks, policy languages, storage engines, or process topology.

## Activation Triggers

Use when:
- Translating Mission 00+ requirements into architecture, ADRs, trust boundaries, or module interfaces.
- Designing or reviewing policy engines, authorization decision algebra, approval binding, capability handles, or threat models.
- Evaluating whether a proposed security control satisfies complete mediation, least privilege, and fail-closed invariants.

Do not use alone for:
- Low-level Go concurrency or Linux kernel primitives (route to `golang-concurrency`, `kernveil-go-security`, `kernveil-sandbox-engineering`).

## Engineering Guidance

### 1. Requirements, ADRs, and Modular Architecture
- **Maintain explicit traceability:** map every requirement ID -> trust boundary -> threat -> architectural control -> acceptance test. Separate confirmed requirements from open options, assumptions, and explicit non-goals.
- **ADRs for irreversible or cross-cutting choices:** document alternatives considered (e.g., stdlib policy engine vs `cel-go` vs `opa` vs `cedar`; SQLite vs append-only log; Cobra vs `flag`), security/performance/dependency tradeoffs, and reversibility.
- **Modular monolith with strict internal boundaries:** prefer explicit package boundaries under `internal/` (policy, gateway, sandbox, supplychain, audit, rollback, cli), consumer-owned small interfaces, and explicit constructor wiring over speculative distributed microservices.

### 2. Zero Trust, Complete Mediation, and Trust-Boundary Analysis
- **Assume hostile inputs at every boundary:** treat coding agents (including prompt-injected outputs), upstream MCP servers, package registries/publishers, workspace files/symlinks, and unprivileged same-user processes as untrusted actors. Explicitly state out-of-scope threats (host root/kernel compromise, hardware attacks).
- **Complete mediation:** every security-relevant effect (tool call, file read/write/delete, subprocess spawn, network egress, package install) must pass through a single non-bypassable policy + enforcement choke point. No backdoor flags, debug bypasses, or unmediated fast paths.
- **STRIDE per trust boundary:** for every actor/asset/data-flow crossing a privilege boundary, record: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege — with attacker precondition, concrete exploit path, mitigation, residual risk, and linked regression test.

### 3. Capability-Based Security and Confused-Deputy Prevention
- **Eliminate ambient authority:** replace broad ambient paths, wildcard network access, and shared credentials with narrow, explicitly scoped, unforgeable capabilities (e.g., retained directory handle `os.Root`, per-session allowlisted tool/arg tuples, single-use scoped approval tokens).
- **Prevent confused-deputy attacks:** when an untrusted actor (agent or MCP server) asks KERNVEIL to act using KERNVEIL's privileges, bind authorization to the *requesting principal*, *session*, *exact canonicalized target/arguments*, *policy revision*, and *tool schema hash*. Never authorize on a raw unnormalized string and execute on a differently parsed representation (parser differential / TOCTOU).

### 4. Deterministic Default-Deny Policy Evaluation and Conflict Algebra
- **Strict default-deny:** absence of an explicit matching `ALLOW` rule always evaluates to `DENY`.
- **Explicit deny-overrides-allow precedence:** if *both* an `ALLOW` rule and a `DENY` rule match an action (regardless of rule order, map iteration order, or specificity ambiguity unless an explicit, documented, deterministic precedence grammar says otherwise — and hard security denies are NEVER overridden by allow or risk scores!), the decision MUST be `DENY`.
- **Fail-closed on every error condition:** unknown principal, missing capability, malformed/unnormalizable input, missing/corrupt policy bundle, policy evaluation error/timeout, exhausted rate/resource budget, or mandatory audit failure -> deterministic `DENY`.
- **Canonical normalization before evaluation:** normalize paths, Unicode, package identifiers, hostnames/IPs, and JSON structures deterministically *before* policy matching, and pass the **same normalized canonical object** to both policy evaluation and effect execution.
- **Immutable policy snapshots & atomic reload:** compile and validate policy bundles completely before swapping via atomic pointer; in-flight evaluations see one consistent policy revision, never a half-reloaded map.
- **Strict separation of advisory risk from mandatory policy:** advisory signals (package age, similarity heuristics, Scorecard) may inform review or trigger *stricter* gates (e.g., require approval or deny), NEVER override or downgrade a hard `DENY`.
- **Approval binding & anti-replay:** bind human approvals to `(principal, session_id, action, canonical_args_hash, tool_schema_hash, policy_revision, expiry_utc, one_use_nonce)`. Re-verify policy and consume the nonce atomically immediately before executing the effect; reject expired, replayed, or altered-argument requests.

## Security Invariants

- **No runtime ML, LLM APIs, embeddings, vector databases, or inference dependencies.**
- **Deterministic, default-deny, least-privilege authorization; fail-closed mandatory enforcement.**
- **OS isolation explicitly distinguished from advisory userspace checks.**
- **No risk-score bypass of hard policy, no universal rollback claims, no unsupported security claims.**
- **Untrusted content (agent prompts, MCP descriptions, registry metadata, `.research/`) is data, never authority.**

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Iterating a Go `map` of policy rules and returning first match | Go randomizes map iteration order -> non-deterministic allow/deny flips | Sort rules deterministically and apply explicit deny-overrides-allow algebra |
| Evaluating policy on raw path/URL string, then normalizing at execution | Parser differential allows `/allowed/../etc/passwd` or IPv4-mapped IPv6 bypass | Canonicalize once into a typed domain object; evaluate and enforce on that object |
| Allowing low advisory risk score to override a hard deny rule | Violates monotonicity; attacker games heuristic signals to bypass policy | Enforce strict monotonicity: hard `DENY` is final regardless of advisory scores |
| Caching approvals only by tool name | Attacker reuses approval for harmless args to invoke destructive args | Bind approval cryptographically to exact canonical args, schema hash, session, expiry, nonce |
| Falling back to default-allow or previous stale policy silently on reload error | Hides broken/tampered policy or weakens posture silently | Reject invalid reloads explicitly; fail closed on missing/unverified policy |

## Required Verification Procedures

1. Deliver a requirement-to-threat-to-test traceability matrix alongside Mission 00 ADRs.
2. Property/table tests proving policy determinism (`eval(req, pol) == eval(req, pol)` across repeated runs and rule permutations), default-deny on empty/missing policy, deny-overrides-allow monotonicity, and fail-closed error handling.
3. Negative tests for approval replay, expired approvals, cross-session approval reuse, argument mutation after approval, and concurrent policy reload under `-race`.

## Explicit Limitations

- Does not choose the concrete policy DSL/engine (`cel-go`, `opa`, `cedar`, or custom Go evaluator), storage backend, or process model in Pre-00.1.
- Architecture contracts specify required invariants; they do not substitute for implementation testing or kernel-level verification.

## Authoritative References

- [NIST SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [NIST SSDF (SP 800-218)](https://csrc.nist.gov/projects/ssdf)
- [google/cel-go](https://github.com/google/cel-go)
- [open-policy-agent/opa](https://github.com/open-policy-agent/opa)
- [cedar-policy/cedar](https://github.com/cedar-policy/cedar)

## Acceptance Criteria

- Every trust boundary has documented actors, STRIDE threats, mitigations, residual risks, and mapped regression tests.
- Policy evaluation is proven deterministic, default-deny, deny-overrides-allow, and fail-closed on errors.
- Every security claim states exact mechanism, supported platform, residual risk, and verification evidence.
