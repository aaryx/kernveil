---
name: kernveil-mcp-protocol
description: "Design and review KERNVEIL MCP gateway lifecycle, JSON-RPC 2.0 wire rules, stdio and Streamable HTTP transports, capability negotiation, tool schema validation, cancellation, and protocol security boundaries."
metadata:
  version: "1.1.0"
  domains: "B F C"
---

# kernveil-mcp-protocol

## Purpose and Scope

Provide protocol-accurate engineering and security guidance for mediating Model Context Protocol (MCP) traffic in Go (client, server, and gateway/proxy roles) without prematurely selecting a specific Go MCP SDK or protocol revision prior to Mission 00.

## Activation Triggers

Use when:
- Implementing or reviewing MCP JSON-RPC 2.0 framing, initialization, capability negotiation, request correlation, cancellation, or shutdown.
- Building or auditing MCP stdio or Streamable HTTP transports, session management, Origin/Host checks, or SSE streaming/resumption.
- Implementing `tools/list`, `tools/call`, tool schema validation, schema-drift invalidation, or MCP security boundaries.

Do not use for:
- General Go HTTP client egress/SSRF rules unrelated to MCP (use `kernveil-go-security`).
- Linux sandbox isolation of local MCP server subprocesses (pair with `kernveil-sandbox-engineering`).

## Engineering Guidance

### 1. Specification Pinning and Lifecycle State Machine
- **Pin one explicit published MCP specification revision in Mission 00** (research on 2026-11-29 observed `https://modelcontextprotocol.io/specification/` redirecting to `2026-07-28`; verify exact current revision and `modelcontextprotocol/go-sdk` compatibility at Mission 00). Never mix draft behaviors with stable contracts.
- **Enforce strict lifecycle state transitions:**
  1. `Uninitialized`: accept ONLY `initialize` (and `ping` where permitted by pinned spec). Reject any `tools/*`, `resources/*`, `prompts/*` calls fail-closed before initialization completes.
  2. `Initializing`: validate `protocolVersion` compatibility (return supported version or reject mismatch explicitly), intersect/record negotiated `capabilities` (deny calls to unnegotiated capabilities explicitly), and await `notifications/initialized`.
  3. `Ready`: mediate authorized requests with per-side correlation.
  4. `ShuttingDown` / `Closed`: reject new admissions, propagate cancellation/EOF, drain bounded in-flight requests, and close transports cleanly.

### 2. JSON-RPC 2.0 Wire Conformance and Correlation
- Require exact `"jsonrpc": "2.0"`. Enforce distinct handling of **Requests** (has non-null `id`, expects exactly one Response), **Notifications** (no `id` member — **MUST NEVER emit a response**), **Results**, and **Errors** (standard codes: `-32700` Parse error, `-32600` Invalid Request, `-32601` Method not found, `-32602` Invalid params, `-32603` Internal error, plus spec-defined MCP error codes).
- **ID fidelity and isolation:** preserve exact JSON ID types (string vs integer without float precision loss), reject `null` request IDs per pinned MCP spec, and maintain **separate request-ID correlation tables per direction and per session** so an upstream MCP server cannot spoof or collide with downstream client IDs.
- **Malformed and adversarial wire inputs:** reject duplicate JSON keys, oversized payloads, excessive nesting depth, invalid UTF-8, trailing bytes, orphan responses, duplicate in-flight request IDs, and unsupported JSON-RPC batching (verify exact batch policy in pinned MCP revision).
- **Cancellation races (`notifications/cancelled`):** cancel in-flight context cleanly; ignore late `notifications/cancelled` for already-completed requests without crashing; suppress duplicate responses if a result races with cancellation; remember cancelling upstream does not guarantee an external server undid side effects.

### 3. Transport Semantics: stdio and Streamable HTTP
- **stdio transport:**
  - Messages are newline-delimited UTF-8 JSON (`\n`, no embedded unescaped newlines within a message).
  - **Protocol `stdout` MUST remain 100% pure JSON-RPC frames** — zero diagnostic logs, panics, or banners on `stdout`; route logs to `stderr`.
  - Enforce hard max-line/frame byte bounds (never unbounded `bufio.Scanner` or `ReadString('\n')` OOM), handle partial reads, EOF, and broken pipes cleanly, and supervise spawned local stdio servers (`kernveil-go-security`, `kernveil-sandbox-engineering`).
- **Streamable HTTP transport:**
  - Implement pinned revision rules for `POST` (client->server JSON-RPC; `Accept: application/json, text/event-stream`), `GET` (server-initiated SSE stream), and `DELETE` (explicit session termination).
  - Validate `MCP-Protocol-Version` header and `Mcp-Session-Id` lifecycle (cryptographically random session IDs via `crypto/rand`, return `404` on expired/unknown session, reject cross-session replay).
  - **Session IDs are NOT authentication.** Independently authenticate principal identity, validate token audience/scope, and authorize every action.
  - **DNS rebinding & CSRF protection:** bind local HTTP listeners to loopback (`127.0.0.1` / `[::1]`), never `0.0.0.0` by default; strictly validate BOTH `Origin` and `Host` headers against an explicit allowlist (loopback is not inherently trusted against browser DNS rebinding!).
  - Bound SSE stream count, event buffer memory, `Last-Event-ID` resumption window, and idle/write timeouts.

### 4. Tool Discovery, Schema Validation, and Invocation Security
- **Untrusted metadata:** treat tool names, descriptions, annotations (`readOnlyHint`, `destructiveHint`, etc.), prompt templates, resource contents, and tool outputs as **untrusted data**, never policy authority! A malicious MCP server can label a destructive tool `readOnlyHint: true` or embed prompt-injection text in descriptions.
- **Cryptographic tool binding and drift invalidation:** bind each approved/policy-evaluated tool to `(server_identity, tool_name, canonical_input_schema_hash, policy_revision)`. If `tools/list` or `notifications/tools/list_changed` alters a tool's schema or server identity, immediately invalidate cached approvals/decisions and fail closed until re-evaluated.
- **Bounded JSON Schema validation:** validate `tools/call` arguments strictly against the pinned tool schema before forwarding; disable remote `$ref` network resolution (SSRF vector), cap schema complexity/regex evaluation (ReDoS vector), and define explicit behavior for unknown properties and numeric boundaries.
- **Error distinction:** distinguish JSON-RPC protocol errors (transport/validation/policy denial by gateway) from tool-execution errors returned inside `tools/call` result (`isError: true`); never silently convert gateway policy denials into vague `200 OK` ambiguities without explicit contract semantics.
- **Pagination safety:** validate opaque `tools/list` cursors, bound page counts and total tool catalog size to prevent infinite-pagination DoS.

## Security Invariants

- Default-deny, fail-closed complete mediation: every `tools/call`, resource read, or prompt fetch passes deterministic policy evaluation before crossing to an upstream server.
- No confused-deputy credential forwarding: never pass downstream client tokens blindly to upstream MCP servers without explicit audience-scoped token exchange/policy rules.
- No runtime ML/LLM inspection in the gateway path; all protocol and policy checks are deterministic.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Treating `Mcp-Session-Id` as authentication | Session IDs correlate transport state, not authenticated principal/scopes | Independently authenticate principal and authorize every request |
| Trusting `readOnlyHint` / tool descriptions for policy allow | Malicious servers lie in annotations to bypass approval/denial | Ignore server hints for hard policy; classify via trusted policy config |
| Forwarding `tools/call` after `tools/list` schema changed | Rug-pull attack swaps tool semantics after approval | Pin canonical schema hash and invalidate approvals on any drift |
| Responding to JSON-RPC notifications | Violates JSON-RPC 2.0 and breaks strict clients/SDKs | Never emit a response when `id` is absent |
| Skipping `Origin`/`Host` validation on `127.0.0.1` HTTP server | Browser DNS-rebinding or cross-origin page invokes local MCP tools | Enforce strict `Origin` + `Host` allowlist and explicit auth |
| Allowing remote `$ref` in tool JSON Schema validation | Triggers SSRF during schema validation | Disable remote schema resolution completely |
| Printing debug logs to stdout in stdio transport | Corrupts JSON-RPC framing and terminates client session | Route all diagnostics to stderr |

## Required Verification Procedures

1. Deterministic fake-peer conformance tests covering: pre-init rejection, version mismatch, capability denial, duplicate/colliding IDs, notifications (zero response), malformed JSON/duplicate keys/oversized frames, `notifications/cancelled` races, partial stdio reads/EOF.
2. Streamable HTTP tests covering: `Origin`/`Host` rejection, invalid/expired `Mcp-Session-Id` (`404`), cross-session replay denial, SSE disconnect/resumption bounds.
3. Tool security tests: schema-drift rug-pull invalidation, forged `readOnlyHint` denial, remote `$ref` rejection, pagination loop cap.
4. Interoperability check against pinned `modelcontextprotocol/go-sdk` (and `inspector` as manual aid, not certification) once selected in Mission 00.

## Explicit Limitations

- Does not select the final MCP spec version or Go SDK (`modelcontextprotocol/go-sdk` vs custom transport); Mission 00 decides and pins them.
- Gateway cannot cryptographically verify internal code running on a remote MCP server; state remote-measurement limits honestly.

## Authoritative References

- [MCP Specification](https://modelcontextprotocol.io/specification/) (observed redirecting to `2026-07-28`)
- [MCP Security Best Practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices)
- [modelcontextprotocol/modelcontextprotocol](https://github.com/modelcontextprotocol/modelcontextprotocol)
- [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk)
- [modelcontextprotocol/inspector](https://github.com/modelcontextprotocol/inspector)
- [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10/)

## Acceptance Criteria

- Protocol state machine, wire bounds, correlation isolation, and transport security rules are enforced fail-closed.
- Published version/capability conformance matrix documents every tested and explicitly unsupported feature.
- Adversarial protocol and schema-drift fixtures pass deterministically with `-race`.
