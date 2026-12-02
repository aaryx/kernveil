# MCP / JSON-RPC Protocol Conformance (Mission 01)

Scope: `internal/protocol`, `internal/gateway`, `internal/capability` on Windows AMD64.
Protocol revisions accepted: `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`
(`gateway.allowed_protocol_versions`, exact string match, no ranges).

## 1. Supported profile statement

KERNVEIL implements a **conservative, mediated subset** of MCP over stdio JSON-RPC 2.0. It is
not a general MCP client library and does not claim conformance with every MUST of every
revision. The enforced profile is:

- One JSON object per line (`\n` terminated); no JSON-RPC batches.
- `jsonrpc` must be exactly `"2.0"`.
- Requests carry `id` (string or number; `null` is only accepted on an error response, per the
  JSON-RPC 2.0 null-id rule preserved from Mission 00.1).
- Responses carry exactly one of `result` or `error`.
- Notifications carry `method` and no `id`, and never receive a response.
- Frames are bounded by `gateway.max_message_bytes` (default 1 MiB) and nesting depth
  `gateway.max_json_depth` (default 32); violation terminates the session with
  `ErrFrameTooLarge`.
- Unknown members inside a JSON-RPC envelope are rejected (`DisallowUnknownFields`).
- Duplicate object members, invalid UTF-8, and trailing bytes are rejected by the strict
  pre-decode validator.

## 2. Session state machine

```
CREATED → INITIALIZING → INITIALIZED → READY → CLOSING → CLOSED
                                   ↘ FAILED → CLOSED
```

Transitions are explicit (`protocol.ValidTransition`) and tested; any unlisted pair is invalid.
Invalid lifecycle messages never authorize an action:

| Situation | Behaviour |
| --- | --- |
| `tools/call` before `initialize` | `-32600` invalid request; audited as an invalid lifecycle attempt |
| `initialize` twice | rejected, session moves to `CLOSING` |
| `notifications/initialized` before `initialize` | dropped; the session is not advanced |
| `initialize` with an unsupported `protocolVersion` | `-32602`, session fails closed |
| Any request after `CLOSING` | rejected; no dispatch |

## 3. Lifecycle and negotiation

1. Client sends `initialize` with `params.protocolVersion`.
2. Gateway validates the version against the configured allowlist, then forwards the request
   upstream and relays the upstream `initialize` result (including upstream `capabilities`
   and `serverInfo`) unchanged.
3. Client sends `notifications/initialized`; the gateway transitions `INITIALIZED → READY`.
4. Only in `READY` are `tools/list` and `tools/call` accepted.

Capability negotiation is **advisory only**: the upstream's advertised capabilities never widen
the gateway's own capability matrix. A server that advertises `resources` still gets
`-32601` for `resources/list`.

## 4. Capability matrix (enforced)

| Method | Direction | Support | Authorization | Failure |
| --- | --- | --- | --- | --- |
| `initialize` | C→S | lifecycle | version allowlist | `-32602` / `-32600` |
| `ping` | C→S | lifecycle | initialized session | `-32600` |
| `tools/list` | C→S | mediated | ready session; discovery is not authorization | `-32600` |
| `tools/call` | C→S | mediated | catalog + trust + schema + policy | `-32003` / `-32602` / `-32603` |
| `notifications/initialized` | C→S notify | lifecycle | must follow `initialize` | dropped if out of order |
| `notifications/cancelled` | C→S notify | lifecycle | must match an in-flight id | no response ever |
| `notifications/tools/list_changed` | S→C notify | observed | notification only | forwarded + audited |
| `resources/*`, `prompts/*`, `sampling/*`, `elicitation/*`, `completion/*`, `logging/*` | any | **denied** | outside supported set | `-32601` + `CAPABILITY_UNSUPPORTED` |
| Server-initiated requests | S→C | **denied** | never authorized | not forwarded; `SERVER_INITIATED_REQUEST_DENIED` |

The matrix lives in `internal/capability` (`Matrix(protocolVersion)`), is data-driven, and is
covered by `TestMatrix_IsConservativeAndComplete`.

## 5. Request/response correlation

- Client request ids are canonicalized (`IDKey`) so `1` and `"1"` never collide.
- A duplicate in-flight id is rejected (`duplicate in-flight request id`) without disturbing the
  original request.
- Responses whose id matches no in-flight request are dropped and audited, never forwarded.
- Server-initiated requests are refused; the client never sees them.
- Cancellation is client→upstream only, id-scoped, and never emits a response to the client.

## 6. Explicit non-support declarations

- **JSON-RPC batches are not supported** and are rejected at parse time (tested).
- **Streamable HTTP transport is not implemented** in Mission 01; the gateway mediates stdio
  only. Client guides in `docs/compatibility/` document stdio configuration.
- **Sampling, elicitation, roots, resources, prompts, logging, completion** are denied by
  default. They may be added only with an authorization model, not merely because the
  specification defines them.
- **No `$ref`-based schema resolution** (see argument validation contract).

## 7. Conformance fixtures and results

Fixtures are generated in-process by the test suites (`internal/protocol`, `internal/gateway`,
`tests/integration`), not downloaded from a third party.

| Fixture | Expected | Result |
| --- | --- | --- |
| Valid initialize → initialized → tools/list | READY, catalog published | PASS |
| `tools/call` pre-initialize | `-32600`, no upstream traffic | PASS |
| Second `initialize` | rejected, session closing | PASS |
| Unsupported `protocolVersion` | `-32602`, fail closed | PASS |
| Batch array frame | parse error, no dispatch | PASS |
| `id: null` request | rejected | PASS |
| `id: null` error response | accepted (M00.1 rule preserved) | PASS |
| Oversized frame | `ErrFrameTooLarge`, session terminated | PASS |
| Duplicate in-flight id | rejected, original completes | PASS |
| Unknown method | `-32601` + audit | PASS |
| `resources/list` while ready | `-32601`, zero upstream calls | PASS |
| Server-initiated request | not forwarded, audited | PASS |
| Cancellation of in-flight call | upstream notified, no client response | PASS |
| Unmatched response id | dropped | PASS |

## 8. Known gaps

- No HTTP transport conformance.
- No formal verification of every MUST in each of the four accepted revisions; the accepted
  revision list is a compatibility statement, not a conformance certificate.
- `outputSchema` is fingerprinted but not used for response validation.
- Progress notifications (`notifications/progress`) are forwarded only if explicitly allowlisted
  via `gateway.allowed_server_methods`; they are not part of the default supported set.
