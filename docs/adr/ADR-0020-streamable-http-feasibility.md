# ADR-0020: Streamable HTTP MCP Transport Feasibility & Security Deferral

**Status:** Accepted (Deferred to Mission 07+)  
**Date:** 2026-12-03  
**Deciders:** KERNVEIL Architecture & Security Assurance Review (Mission 06)

---

## Context

In the Model Context Protocol specification (`2025-03-26` and the `2026-07-28` update favoring stateless per-request HTTP POST semantics), remote and local clients increasingly support Streamable HTTP alongside classic stdio transport. KERNVEIL currently mediates exclusively over stdio (`kernveil proxy --config ... -- <cmd>`) while accepting protocol version string `"2026-07-28"` inside its stdio capability firewall (`internal/config`, `internal/capability`).

Adding an unhardened HTTP listener to KERNVEIL before designing equivalent security controls would introduce severe regressions compared to the kernel/pipe guarantees of stdio mediation.

---

## Security Threat Model for Streamable HTTP

1. **Localhost Browser DNS Rebinding / CSRF:** A listening localhost HTTP gateway without strict `Origin` allowlisting and cryptographic bearer/session binding can be probed by malicious browser scripts.
2. **Stateless `POST` (`2026-07-28`) vs Stateful Authorization & Catalog Binding:** KERNVEIL's MCP gateway binds `sessionID`, `catalog.Store` generation freshness, schema-drift flags, and single-use capability approvals (`O_CREATE|O_EXCL` claims) to an authenticated lifecycle. Stateless per-request POST requires an explicit encrypted/signed session token (`MCP-Session-Id` backed by KERNVEIL's `identity` store) so requests cannot replay or bypass `initialize` / `tools/list` ordering.
3. **SSE Response Buffering & DoS Bounds:** Chunked/SSE upstream streams require strict per-event byte/depth caps, idle stream timeouts, and non-blocking client drop detection matching `protocol.ReadLineBounded`.
4. **TLS & Outbound SSRF When Proxying Remote Upstreams:** Proxying HTTP upstreams must pass `internal/netguard` SSRF/DNS-rebinding protections, TLS >= 1.2, and explicit certificate pinning/OAuth scope policies rather than acting as an open relay.

---

## Decision

1. **Do NOT rush a partial Streamable HTTP server in Mission 06.** Keep `kernveil proxy` strictly stdio-only in `0.6.0-mission06` with zero speculative HTTP gateway surface.
2. **Adopt strict prerequisites for Mission 07+ HTTP transport implementation:**
   - Bind HTTP transport only on loopback (`127.0.0.1` / Unix domain socket) by default unless explicit mutual TLS is configured.
   - Enforce strict `Origin` header validation & per-session Ed25519/HMAC bearer binding tied to `internal/identity`.
   - Route every upstream HTTPS call through `internal/netguard.SafeDialContext`.
   - Preserve exact pre-dispatch mandatory audit ordering (`INV-02`) and single-use approval semantics (`INV-05`) identically across stdio and HTTP adapters.

---

## Consequences

- Remote HTTP MCP clients must currently bridge locally via a verified stdio wrapper until Mission 07+ lands full Streamable HTTP hardening.
- Attack surface in `0.6.0-mission06` remains minimal, auditable, and strictly fail-closed.
