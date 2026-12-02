# ADR-0004: Policy Representation and Deterministic Authorization Semantics

**Status:** Accepted (Mission 00)

## Context
Mission 00 requires deterministic default-deny authorization, explicit deny precedence, argument constraints, stable reason codes, explainability, and zero runtime AI/ML dependencies. Candidates evaluated: typed Go declarative rules, `google/cel-go`, and `open-policy-agent/opa`.

## Decision
Adopt a **typed declarative Go policy model (`internal/policy`)** compiled from validated `kernveil.json` policy rules:
- Sorted deterministic rule evaluation (zero map-iteration dependence).
- Default-deny when no rule matches.
- Explicit precedence: any matching `DENY` overrides all `ALLOW` / `REQUIRE_APPROVAL`; `REQUIRE_APPROVAL` fails closed (`DENY`) in Mission 00 until Mission 04 approval binding exists.
- Scoped by `(server_id, tool_name, operation, capability)` with structured argument constraints (exact, prefix, enum, denied keys/patterns).

## Alternatives Considered
- `cel-go` or `opa`: rich expression languages, but pull large AST/compiler/runtime dependency graphs unnecessary for Mission 00 tool/package mediation.

## Consequences
- Fast, zero-dependency, easily fuzzed and property-tested evaluator with exact reason codes and human/JSON explanations (`policy explain`).
- Complex relational policies (if needed in Mission 01+) can extend the typed AST or evaluate `cel-go` via a new ADR.
