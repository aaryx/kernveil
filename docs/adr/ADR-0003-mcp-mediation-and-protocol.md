# ADR-0003: MCP Protocol Implementation and Transparent Mediation Strategy

**Status:** Accepted (Mission 00)

## Context
`github.com/modelcontextprotocol/go-sdk` targets building MCP servers and clients. A transparent security gateway must inspect raw JSON-RPC bytes before struct binding, reject duplicate keys and oversized lines, preserve exact JSON request ID types (`string` vs `int`), maintain isolated client-side vs upstream-side correlation maps, enforce pre-init state machines, and mediate `tools/list` / `tools/call` without altering valid tool semantics or forwarding unnegotiated server-initiated calls.

## Decision
Implement a scoped, pure-Go JSON-RPC 2.0 and MCP stdio mediator (`internal/protocol` + `internal/gateway`) targeting pinned MCP specification revisions (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`).

## Alternatives Considered
- Wrapping `modelcontextprotocol/go-sdk` directly. Deferred to Mission 01 interoperability testing: high-level server/client abstractions hide raw wire validation (duplicate keys, raw ID collision isolation) and introduce an external dependency tree.

## Consequences
- Full control over wire bounds, duplicate-key rejection, strict lifecycle enforcement, and pre-dispatch audit ordering.
- Requires dedicated wire conformance tests and future cross-testing against `go-sdk` / `inspector` in Mission 01.
