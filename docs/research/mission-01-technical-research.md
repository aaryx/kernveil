# Mission 01 Technical Research

Date: 2026-11-30. Author: KERNVEIL engineering (agent-assisted).
Purpose: resolve the implementation decisions Mission 01 actually needed. This is not a survey.

## 1. Method and honesty statement

Research was limited to decisions that had to be made before code: canonicalization profile,
schema-validation strategy, capability surface, identity binding, and trust persistence. Every
claim below is tagged:

- **CONSULTED** — primary source read during this mission for the stated decision.
- **DOCUMENTED** — standard/specification cited for orientation; KERNVEIL does **not** claim
  byte-level conformance to it.
- **NOT VERIFIED HERE** — assertion taken from prior mission evidence or vendor documentation
  without independent reproduction in this workspace.

No third-party reference repository was cloned, installed, or executed. No licence-bearing code
was copied.

## 2. Protocol sources

| Source | Use | Status |
| --- | --- | --- |
| https://www.jsonrpc.org/specification | Envelope rules, id semantics, error codes, null-id rule | DOCUMENTED |
| https://modelcontextprotocol.io/specification/ | Lifecycle, `initialize`, capabilities, `tools/list`, `tools/call`, pagination | CONSULTED |
| https://github.com/modelcontextprotocol/modelcontextprotocol | Revision history and schema files for tool definitions | CONSULTED (read-only) |
| https://github.com/modelcontextprotocol/go-sdk | Reference behaviour for lifecycle and tool schemas | NOT VERIFIED HERE (not adopted; zero external runtime dependencies preserved) |
| https://github.com/modelcontextprotocol/inspector | Interoperability expectations for a stdio client | DOCUMENTED |

### Decisions taken

1. **Do not upgrade the negotiated revision set opportunistically.** Mission 00.1 already
   accepted a fixed list. Mission 01 keeps the list to four exact strings and makes the
   *enforced* capability boundary revision-independent. Rationale: a new revision string must
   not quietly widen authority. Adding a revision is an explicit configuration change.
2. **No JSON-RPC batches.** The MCP stdio profile is line-delimited and KERNVEIL's mediation,
   correlation, and audit model is per-message. Batch support would create ambiguous
   authorization units (one frame, several protected operations), so batches are rejected and
   documented as unsupported.
3. **Capability negotiation is advisory.** The specification lets a server advertise
   capabilities; it does not require a client to grant authority from them. KERNVEIL therefore
   advertises and mediates only its own matrix, and a server advertising `resources` still
   receives `-32601`.
4. **Cancellation is notify-only and id-scoped**, matching the JSON-RPC rule that
   notifications never receive responses.

## 3. Canonicalization for tool fingerprints

| Source | Use | Status |
| --- | --- | --- |
| https://www.rfc-editor.org/rfc/rfc8785 | JSON Canonicalization Scheme (JCS) as the baseline idea | DOCUMENTED |
| https://json-schema.org/ | Tool `inputSchema` semantics | DOCUMENTED |
| https://github.com/json-schema-org/JSON-Schema-Test-Suite | Reference for expected validation behaviour | NOT RUN (no validator dependency adopted) |

### Decision: a narrower, versioned profile instead of RFC 8785

RFC 8785 (JCS) canonicalizes *any* JSON value deterministically, including ECMAScript number
serialization and full Unicode escaping rules. KERNVEIL does not need a general canonicalizer;
it needs a digest over a **fixed, security-relevant subset** of a tool definition, with
explicit presence semantics.

Chosen profile: `kernveil-tool-fingerprint-v1`.

Rules (implemented in `internal/fingerprint`):

1. Input fields, in a fixed order: profile version, configured server id, tool name,
   description, `inputSchema`, `outputSchema`, `annotations`, then every additional member in
   ascending name order.
2. Absent and `null` are distinct and are recorded as presence flags *and* values, so removing
   a field changes the digest.
3. Object members are emitted sorted by key; arrays keep declaration order (array order is
   semantically meaningful in schemas).
4. Numbers are preserved **lexically** (`json.Number`), so `1`, `1.0`, and `1e0` are different
   inputs. This is deliberate: a schema that changes numeric literals is a changed definition.
5. Strings are emitted as JSON-escaped UTF-8 with invalid UTF-8 rejected outright.
6. No string concatenation with ambiguous delimiters: the payload is a canonical JSON object
   serialized by KERNVEIL's own writer, then SHA-256 over the UTF-8 bytes.
7. All other members are retained ("unknown members are bound"), so vendor metadata cannot be
   changed without a digest change. Volatile fields are simply not part of the definition.
8. Bounds: 256 members, 64 KiB total, name ≤ 128 bytes.

**Why this is not an RFC 8785 claim:** JCS specifies number formatting and escaping KERNVEIL
deliberately does not implement, and KERNVEIL's profile omits fields JCS would include. Calling
this "RFC 8785 compliant" would be false. The profile is documented and versioned so that a
future switch to strict JCS is an explicit profile bump that invalidates all stored trust.

**Security consequence:** fingerprints bind *advertised metadata*, not behaviour. An upstream
can serve different code with identical metadata. This is stated in every trust document and is
the central limitation of Mission 01.

## 4. Structured argument validation

Options evaluated:

| Option | Verdict |
| --- | --- |
| Full JSON Schema library (e.g. santhosh-tekuri/jsonschema) | Rejected: new runtime dependency, large surface, `$ref`/remote resolution risk, conflicts with the zero-dependency constraint |
| `$ref`-resolving validator implemented in-house | Rejected: reference resolution invites SSRF and unbounded recursion; correctness risk too high |
| Documented bounded subset + refuse-to-compile on unsupported keywords | **Adopted** |

Rationale: for a security control, *refusing to enforce an unknown constraint* is safer than
silently ignoring it. Refusing at compile time makes the gap visible to the operator and
auditable. The subset covers the constraints that actually appear in tool schemas
(`type`, `properties`, `required`, `items`, `enum`, numeric and length bounds, `pattern`,
`const`, `additionalProperties:false`).

Conformance to the official JSON-Schema-Test-Suite is **not claimed**: the suite exercises
keywords KERNVEIL rejects by design.

## 5. Competitive architecture review (public information only)

| Project | Relevant idea | What KERNVEIL took | What it did not take |
| --- | --- | --- | --- |
| https://github.com/pipelab-org/pipelock | MCP interception with policy | Confirmation that tool-level policy is the useful granularity | Its implementation (not read in depth, no code copied) |
| https://github.com/docker/mcp-gateway | Gateway multiplexing and secrets isolation | Separation of gateway identity from server identity | Container-based isolation (Mission 03) |
| https://github.com/open-policy-agent/opa | Decision explainability, deny-overrides | Explainable decisions with stable reason codes | Rego: arbitrary policy evaluation is explicitly out of scope |
| https://github.com/google/cel-go | Safe expression evaluation | Nothing runtime; validated that a typed rule model is sufficient | CEL dependency |
| https://github.com/cedar-policy/cedar | Policy validation and conflict detection | Compile-time conflict detection (`ValidateConflicts`) | Cedar language/dependency |

Repository ownership/availability: verified only as public GitHub URLs at time of writing
(**NOT VERIFIED HERE** beyond that). No code was copied, so no licence obligations are created.

**Decision recorded:** KERNVEIL stays with a bounded, typed, data-driven rule model. No policy
scripting language, no expression evaluator, no WASM policy plugins in Mission 01.

## 6. Zero-trust and supply-chain references

| Source | Use | Status |
| --- | --- | --- |
| https://csrc.nist.gov/publications/detail/sp/800-207/final | Zero-trust tenets: per-request decision, no implicit trust from network location | DOCUMENTED |
| https://csrc.nist.gov/projects/ssdf | Secure development practices framing for the closure report | DOCUMENTED |
| https://owasp.org/projects/mcp-top-10/ | Threat categories for MCP (tool poisoning, excessive agency, etc.) | CONSULTED |
| https://go.dev/doc/security/ | Go vulnerability handling | CONSULTED |
| https://go.dev/doc/security/fuzz/ | Native fuzzing practice | CONSULTED |

### Decisions taken from these sources

- **Per-request decision, no cached authority.** Every `tools/call` re-evaluates trust, schema,
  and policy. There is no "session is trusted" shortcut.
- **Tool descriptions are untrusted data.** Descriptions are fingerprinted and displayed, never
  parsed for instructions, never used to grant capabilities (OWASP tool-poisoning class).
- **Annotations are hints, not authority.** `readOnlyHint`/`destructiveHint` are fingerprinted
  but never consulted for authorization.
- **No implicit trust from local origin.** A local stdio server gets no more authority than a
  remote one; identity comes from configuration, authority from policy.

## 7. Package age semantics (Phase O)

The prior mission reported npm `express` as `PACKAGE_TOO_RECENT`. The Mission 01 review found
the cause: package age and version age were computed from a single timestamp. Fixes:

- `PACKAGE_TOO_RECENT` now means the *first known release* of the package is younger than
  `supply_chain.min_package_age_days` (conservative fallback: resolved version time; if neither
  is available the metadata is `METADATA_INCOMPLETE`, which fails closed).
- `VERSION_TOO_RECENT` means the *resolved version* is younger than
  `supply_chain.min_version_age_days` (0 by default, i.e. disabled, preserving M00.1 config
  compatibility).
- Both thresholds are independent and both reason codes are now accurate about which threshold
  fired.

Regression fixtures: established package + brand-new version, newly created package, missing
creation timestamp, future timestamp, multiple release timestamps.

## 8. Open questions deliberately left to later missions

1. Signed configuration and executable digest pinning (Mission 02/05).
2. Strict RFC 8785 profile as an alternative fingerprint profile (only if a second consumer
   needs it; would require a migration path for trust records).
3. Response-schema validation against `outputSchema` (needs streaming limits and its own
   contract).
4. Streamable HTTP transport and its auth model.
