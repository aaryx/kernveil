# ADR-0010: Bounded JSON Schema Subset Instead of a Full Validator

Status: Accepted (Mission 01)

## Context

Tool `inputSchema` is attacker-influenced data (the upstream server writes it). Validating
arguments against it is a security control, so it must not:
silently ignore constraints, fetch remote `$ref`s, recurse without bound, or introduce a large
dependency with its own vulnerability surface. Mission 01 also requires preserving zero external
runtime dependencies unless genuinely necessary.

Options:

1. A full JSON Schema implementation (third-party dependency).
2. An in-house validator supporting `$ref` and composition keywords.
3. A documented subset that *refuses to compile* schemas it cannot enforce.

## Decision

Option 3, implemented in `internal/schema`.

- Supported: `type` (union of primitives), `properties`, `required`,
  `additionalProperties:false`, `items`, `enum`, `const`, `minimum`, `maximum`,
  `exclusiveMinimum`, `exclusiveMaximum`, `minLength`, `maxLength`, `minItems`, `maxItems`,
  `pattern` (RE2), plus inert annotations (`title`, `description`, `default`, `examples`,
  `$schema`, `$id`, `$comment`).
- Rejected at compile time with `SCHEMA_UNSUPPORTED_KEYWORD`: `$ref`, `allOf`, `anyOf`, `oneOf`,
  `not`, conditionals, `patternProperties`, `propertyNames`, `dependentSchemas`,
  `unevaluatedProperties`, format assertions, remote references.
- `false` (accept-nothing) schemas are rejected as unsafe no-ops; `true` compiles to accept-all.
- Bounds: schema bytes, depth, and a 20,000-node work budget per validation; compile work counts.
- Arguments are decoded strictly (no duplicate keys, no trailing bytes, bounded size, valid UTF-8);
  `null` does not satisfy an object-typed schema.
- Gateway position: validation runs **before** policy and dispatch, and is independent of
  authorization (schema-valid ≠ authorized).

## Consequences

- A tool requiring `oneOf`/`$ref` cannot be called with validation enabled. The operator sees a
  clear failure instead of unenforced constraints. This is the deliberate trade: *refuse, don't
  pretend*.
- No new runtime dependency, no SSRF surface from reference resolution, bounded CPU.
- The subset is narrower than JSON Schema; this is documented and not claimed as conformance.
- Policy argument rules complement the subset for cross-field or value-specific restrictions.

## Evidence

`docs/security/argument-validation-contract.md`, `internal/schema` tests, `FuzzValidateNeverPanics`
(417,850 execs), mutation M03,
`TestMission01_SchemaValidationBlocksInvalidArguments` (0 upstream calls),
`TestMission01_UnsupportedSchemaKeywordFailsClosed`.
