# Argument Validation Contract (Mission 01)

Packages: `internal/schema` (validator), `internal/gateway` (enforcement point).
Status: **IMPLEMENTED** subset; documented limitations below.

## 1. Position in the pipeline

```
catalog entry → fingerprint → trust state → SCHEMA VALIDATION → policy argument rules → audit → dispatch
```

Schema validation answers *"is this call well-formed for the advertised tool?"*. It never
answers *"is this call authorized?"*. A schema-valid argument set can still be denied by policy;
a schema-invalid one is rejected before policy and never dispatched.

KERNVEIL does **not** claim to implement JSON Schema. It implements a reviewed subset, and it
refuses schemas it cannot enforce rather than ignoring constraints.

## 2. Supported keywords

| Keyword | Support |
| --- | --- |
| `type` (single or union of the supported types) | object, array, string, number, integer, boolean, null |
| `properties`, `required`, `additionalProperties: false` | object structure, presence, unknown-member rejection |
| `items` | array element schema |
| `enum` | exact scalar membership |
| `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum` | numeric bounds |
| `minLength`, `maxLength` | string length (Unicode code points) |
| `minItems`, `maxItems` | array bounds |
| `pattern` | RE2 (Go `regexp`) match, schema size bounded |
| `const` | exact scalar equality |
| `description`, `title`, `default`, `examples`, `$schema`, `$id`, `$comment` | accepted, no security effect |

`$ref`, `allOf`, `anyOf`, `oneOf`, `not`, `if/then/else`, `patternProperties`,
`propertyNames`, `dependentSchemas`, `unevaluatedProperties`, format assertions, and remote
references are **rejected at compile time** with reason `SCHEMA_UNSUPPORTED_KEYWORD`. An
operator who needs them must express the constraint in policy argument rules instead.

Boolean schemas: `true` compiles to an accept-all validator; `false` is rejected as an unsafe
no-op (a tool that accepts nothing should not be callable).

## 3. Bounds and resource limits

| Bound | Default | Config |
| --- | --- | --- |
| Schema bytes | 64 KiB | `schema_validation.max_schema_bytes` |
| Arguments bytes | 1 MiB (also bounded by `gateway.max_message_bytes`) | `gateway.max_message_bytes` |
| Schema nesting depth | 32 | `schema_validation.max_depth` |
| Validation work budget | 20,000 nodes visited per call | fixed |
| Disable | never by default | `schema_validation.disable` (explicit, audited posture change) |

Exceeding the work budget fails closed with `SCHEMA_WORK_BUDGET_EXCEEDED`. Compilation itself
counts against the budget, so a pathological schema cannot be used to burn CPU during refresh.

## 4. Decoding rules (fail closed)

- Non-object JSON `arguments` are rejected for object-typed schemas, including JSON `null`.
- Invalid UTF-8, duplicate JSON members, trailing bytes after the value, and oversized input are
  rejected before schema evaluation.
- `additionalProperties` is only enforced when the schema explicitly says `false`; unknown
  members are otherwise permitted by the schema layer, and *separately* constrained by
  `arg_constraints.allowed_keys_only` when an operator needs strict allowlisting.
- Number handling preserves lexical form for fingerprinting and uses `json.Number` for
  comparisons, so `1`, `1.0`, and `1e0` compare numerically equal but fingerprint differently.
- Missing vs null are distinct: a `required` key must be present; a present `null` must satisfy
  the declared type.

## 5. Reason codes

| Code | Trigger |
| --- | --- |
| `SCHEMA_INVALID` | Malformed or unparseable schema |
| `SCHEMA_UNSUPPORTED_KEYWORD` | Keyword outside the enforced subset |
| `SCHEMA_TOO_LARGE` / `SCHEMA_TOO_DEEP` | Schema bounds exceeded |
| `SCHEMA_WORK_BUDGET_EXCEEDED` | Validation work limit exceeded |
| `ARGUMENT_SCHEMA_VIOLATION` | Arguments do not satisfy the schema (path is reported) |
| `ARGUMENTS_MALFORMED` | Arguments are not decodable JSON for the declared type |

Client-visible failures are `-32602 invalid params`; the durable audit record carries the
reason code and the failing JSON path.

## 6. What this does not do

- It does not make a tool safe. A schema-valid `{"cmd":"rm -rf /"}` is still a malicious call;
  policy argument rules are the control for that.
- It does not prove the upstream honours its own schema. The upstream may mutate state on any
  call it receives.
- It does not implement format semantics (`email`, `uri`), semantic versioning, or remote
  `$ref` resolution.

## 7. Evidence

`internal/schema` unit tests (types, unions, bounds, pattern, enum, budget, depth, unsupported
keywords), `FuzzValidateNeverPanics`, integration tests
`TestMission01_SchemaValidationBlocksInvalidArguments` and
`TestMission01_UnsupportedSchemaKeywordFailsClosed` (the upstream receives zero calls), and
mutation `M03-schema-validation-gate`.
