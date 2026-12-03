# MCP Client Compatibility Matrix (Mission 06)

**Mission:** 06 (M06-023 Client Integration Verification)  
**Transport Scope:** Stdio MCP JSON-RPC 2.0 (`2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`)

---

## 1. Compatibility Matrix

| Client | Transport | Integration Pattern | Proven Protocol Guarantees | Status / Caveat |
|---|---|---|---|---|
| **Claude Desktop** | stdio (`mcpServers`) | `"command": "kernveil", "args": ["proxy", "--config", ..., "--", ...]` | Strict stdio framing, default-deny `tools/call`, schema/drift gating, `_meta.kernveil` stripping | Verified via stdio gateway protocol tests; desktop GUI manual smoke not run (`NOT RUN` GUI binary) |
| **Codex CLI** | stdio (`[mcp_servers.*]` TOML) | `command = "kernveil"`, `args = ["proxy", "--config", ..., "--profile", ...]` | Full `GATEWAY` + optional Linux `CONFINED` mode on Ubuntu/WSL2 | Config syntax pinned in `examples/clients/codex-config.toml` |
| **Gemini CLI** | stdio (`mcpServers` JSON) | `command: "kernveil"`, `args: ["proxy", "--config", ..., "--", ...]` | Supported `2025-11-25` & `2026-07-28` handshake + audit journal | Config pinned in `examples/clients/gemini-cli.json` |
| **Cursor** | stdio (`mcp.json`) | `command: "kernveil"`, `args: ["proxy", ...]` | Stdout strict JSON-RPC isolation (`diagOut` -> stderr only) | Config pinned in `examples/clients/cursor-mcp.json` |
| **Antigravity** | stdio (`mcpServers` JSON) | `command: "kernveil"`, `args: ["proxy", ...]` | Fail-closed policy, human approval tokens, tool catalog staleness block | Config pinned in `examples/clients/antigravity-mcp.json` |
| **MCP Inspector** | stdio CLI wrapper | `npx @modelcontextprotocol/inspector kernveil proxy --config ... -- <server>` | Verified notification passthrough & capability firewall rejections | Streamable HTTP inspector mode explicitly unsupported (`ADR-0020`) |
