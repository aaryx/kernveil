# Data Flow

Mission 01. Two flows: control (authorization) and evidence (audit). They are coupled at exactly
one point: the durable record must exist before dispatch.

## 1. `tools/call` — authorized path

```
agent ──frame──► gateway.readClientLoop
                   │  ReadLineBounded(max_message_bytes)
                   │  ParseMessage(strict JSON-RPC, depth, UTF-8, no batches)
                   ▼
                 lifecycle check (READY required)
                   ▼
                 capability.Lookup(method, CLIENT_TO_SERVER) → SUPPORTED_MEDIATED
                   ▼
                 decode params {name, arguments}
                   ▼
                 catalog.Snapshot().Get(server_id, name)
                   │   missing → TOOL_NOT_IN_CATALOG, deny, audit, no dispatch
                   ▼
                 entry.Fingerprint (computed at discovery, generation-bound)
                   ▼
                 tooltrust.Evaluate(server, tool, fingerprint, profile)
                   │   CHANGED/UNAVAILABLE/UNKNOWN → policy sees that state
                   ▼
                 schema.ValidateRaw(arguments)         [schema_validation enabled]
                   │   violation → -32602, audit ARGUMENT_SCHEMA_VIOLATION, no dispatch
                   ▼
                 policy.Evaluate(Action{session, request, server, tool, operation,
                                         trust_state, fingerprint, args})
                   │   deny → -32003 / MONITOR_WOULD_DENY, audit, dispatch only in MONITOR
                   ▼
                 authorizationRecord{...} + audit.Append(AUTHORIZED_PRE_DISPATCH)
                   │   audit failure + mandatory → -32603, no dispatch
                   ▼
                 write upstream frame; mark in-flight(id → request)
```

## 2. Response path

```
upstream ──frame──► gateway.readUpstreamLoop
                      │  ParseMessage
                      │  response id → in-flight map
                      │  no match → drop + audit (never forwarded)
                      │  match → outcome classification:
                      │           result.isError → UPSTREAM_TOOL_IS_ERROR
                      │           error         → UPSTREAM_RPC_ERROR
                      │           result        → UPSTREAM_OK
                      ▼
                    audit outcome record → forward frame to agent → delete in-flight
```

Timeout path: the per-request timer fires, the gateway emits `-32000`-class timeout to the agent,
records `UPSTREAM_TIMEOUT` with outcome `UNKNOWN` (the upstream may still act), and cancels
upstream work where possible.

## 3. Discovery path

```
agent tools/list ─► gateway validates READY
                 ─► forward upstream
                 ─► page loop (bounded by catalog.max_pages)
                      each page: decode → bounds → duplicate check
                      on cursor: continue; on failure: CATALOG_PAGINATION_FAILED,
                                 previous snapshot retained, client gets an error
                 ─► catalog.Publish(all pages, complete=true)
                      ├─ generation++ (monotonic)
                      ├─ fingerprint each definition
                      ├─ audit CATALOG_GENERATION_PUBLISHED
                      └─ compare against trust: TOOL_METADATA_DRIFT when changed
                 ─► relay the last upstream page to the agent
```

`tools/list` never creates trust and never authorizes a call.

## 4. Trust administration path (out of band)

```
operator ─► kernveil tools list|inspect|fingerprint   (discovery + display)
         ─► kernveil trust enroll --server --tool --fingerprint [--replace]
         ─► kernveil trust revoke  --server --tool
                │
                ▼
        tooltrust store: mutate → validate → temp file → fsync → rename
                │
                ▼
        next gateway lookup reloads on mtime/size change (in-session revocation works)
```

The MCP client has no path to any trust mutation: no CLI command is exposed over MCP, and the
gateway never writes trust records.

## 5. Evidence flow

| Event | Record |
| --- | --- |
| Session start/close, invalid lifecycle | session records |
| Capability refusal | `CAPABILITY_UNSUPPORTED` / `CAPABILITY_DENIED_*` |
| Catalog publish/failure | `CATALOG_GENERATION_PUBLISHED`, `CATALOG_PAGINATION_FAILED`, `CATALOG_PUBLISH_REJECTED` |
| Trust change observed | `TOOL_METADATA_DRIFT`, `TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE` |
| Schema refusal | `ARGUMENT_SCHEMA_VIOLATION`, `TOOLS_LIST_CHANGED_OBSERVED` |
| Policy refusal | decision reason codes (`POLICY_DEFAULT_DENY`, `POLICY_EXPLICIT_DENY`, `POLICY_TRUST_REQUIRED`, ...) |
| Authorized call | `AUTHORIZED_PRE_DISPATCH` (before) + outcome (after) |
| Server-initiated request | `SERVER_INITIATED_REQUEST_DENIED` |

Argument values are redacted by key (`audit.redact_keys`) and, where a digest is recorded, it is
a keyed digest of canonical arguments — not a plain hash of low-entropy secrets (see
`docs/security/limitations.md`).

## 6. Data that never crosses a boundary

- The upstream process never receives the trust store path, policy file, or authorization record.
- The agent never receives upstream stderr or server-initiated requests.
- KERNVEIL never reads agent credentials or environment beyond the subprocess allowlist.
