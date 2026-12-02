# Defense-in-Depth Validation

Adapted from Jesse Vincent's `systematic-debugging/defense-in-depth.md` (MIT). See `ATTRIBUTION.md` and `LICENSE`.

## Core Principle

Validating at a single entry point is fragile: alternate callers, refactors, deserialization paths, or test doubles can bypass it. After fixing a root cause, enforce invariants at every trust boundary the data crosses.

## Four Layers of Defense

1. **Layer 1 — Boundary / Input Parsing:** Reject empty, malformed, oversized, unnormalized, or out-of-range inputs at CLI, MCP, HTTP, and config boundaries before constructing internal domain objects.
2. **Layer 2 — Domain / Policy Invariants:** Enforce invariants inside constructors and policy/authorization engines (unforgeable validated types, default-deny on missing/invalid state, explicit error returns rather than zero-value fallbacks).
3. **Layer 3 — Execution / OS Guards:** Enforce containment at the point of effect (retained directory handles/`os.Root`, allowlisted argv/env, kernel primitives such as Landlock/seccomp/namespaces where supported). Advisory checks in Layers 1–2 do not replace OS containment in Layer 3.
4. **Layer 4 — Structured Forensic Diagnostics:** Emit redacted, structured audit/diagnostic context at failure boundaries so bypass attempts and regressions are immediately attributable.

## Verification

Test each layer independently: verify that even if Layer 1 is bypassed in a direct unit call to Layer 2 or Layer 3, the lower layer still fails closed.
