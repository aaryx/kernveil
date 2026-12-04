# ADR-0024: Streamable HTTP Transport Deferral and Mission 08 Runtime Contract

**Status:** Accepted  
**Date:** 2026-12-04  
**Context:** KERNVEIL Mission 08 (`v0.8.0-rc.1`)  
**Supersedes / Extends:** [ADR-0020](ADR-0020-streamable-http-feasibility.md)

## Decision

KERNVEIL `v0.8.0-rc.1` retains **stdio-only MCP mediation** (`kernveil proxy --config ... -- <cmd>`) and continues to accept modern MCP protocol version strings cleanly inside the stdio gateway capability firewall.

Streamable HTTP transport (`POST` + SSE listener/client proxy) remains deferred to post-`v0.8.0-rc.1` (`v0.9.0+`) and is **explicitly unsupported** in this pre-release.

## Rationale

1. **Zero Unhardened Network Surface:** Opening an HTTP listener introduces local-browser CSRF, DNS-rebinding, header-injection, cross-session token replay across stateless HTTP requests, and SSE chunk buffering DoS vectors unless every control established in [ADR-0020](ADR-0020-streamable-http-feasibility.md) is implemented and adversarially tested end-to-end.
2. **Scope Discipline:** Mission 08 prioritized closing verified security, distribution, rooted provenance (`ADR-0023`), SSRF, and concurrency guarantees in the stdio gateway, supply-chain verifier, and Linux confinement runtime rather than rushing a partial HTTP transport.
3. **Fail-Closed Interoperability Posture:** All major desktop/CLI MCP clients tested (`Codex CLI`, `Claude Code`, `Claude Desktop`, `Cursor`, `Gemini CLI`, `Antigravity`) natively support stdio servers (`examples/clients/`). Any client lacking stdio transport must be documented as unsupported rather than routed over an unmediated HTTP bridge.

## Preconditions for `v0.9.0` Implementation

Before enabling Streamable HTTP in any future release:
- Loopback-only (`127.0.0.1` / Unix domain socket) default bind with strict `Origin` header rejection.
- Per-session cryptographic bearer binding (`MCP-Session-Id`) verified against `internal/identity` with constant-time comparison and replay rejection.
- Outbound HTTPS upstream calls routed exclusively through hardened `internal/netguard.SafeDialContext` (`Proxy: nil`, special-purpose IP blocklist, `TLS >= 1.2`).
- Identical pre-dispatch durable audit ordering (`INV-02`) and catalog staleness/fingerprint enforcement (`INV-04`).
