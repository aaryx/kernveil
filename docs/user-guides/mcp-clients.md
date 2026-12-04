# Wrapping MCP Clients with KERNVEIL (`M07-027`)

KERNVEIL mediates any **stdio-based MCP client** (`Claude Desktop`, `Claude Code`, `Cursor`, `Gemini CLI`, `OpenAI Codex CLI`, `Antigravity`) by replacing the raw server `command` / `args` with `kernveil proxy --config <kernveil.json> [--profile <sandbox.json>] -- <server-cmd> [args...]`.

## Tested Client Config Snippets

Ready-to-use client templates are shipped in [examples/clients/](../../examples/clients/):
- [claude-desktop.json](../../examples/clients/claude-desktop.json)
- [cursor-mcp.json](../../examples/clients/cursor-mcp.json)
- [gemini-cli.json](../../examples/clients/gemini-cli.json)
- [codex-config.toml](../../examples/clients/codex-config.toml)
- [antigravity-mcp.json](../../examples/clients/antigravity-mcp.json)

Additional client-specific notes live in [docs/compatibility/README.md](../compatibility/README.md).

## Windows vs Linux Profile Rule

- **Portable (`GATEWAY`) wrapping:** Omit `--profile` on Windows/macOS/`linux/arm64` so KERNVEIL enforces policy rules, schema validation, tool fingerprinting, and append-only audit logging without requiring Linux namespaces.
- **Kernel-Confined (`--profile`) wrapping:** Supported on `linux/amd64` with `confined_supported: true` (`kernveil sandbox doctor --json`). Passing `--profile` on unsupported hosts fails closed with exit code `2` cleanly before starting the MCP server.
