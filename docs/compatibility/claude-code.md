# Claude Code

Status: **DOCUMENTATION VERIFIED** (syntax), **CONFIGURATION VALIDATED**, **SYNTHETIC PROTOCOL
VERIFIED**, **REAL CLIENT RUNTIME: NOT TESTED**.

## Current syntax (as documented by Anthropic)

```
claude mcp add --transport stdio kernveil -- kernveil proxy --config kernveil.json -- python server.py
```

`--` separates Claude's own flags from the server command; everything after it is passed untouched.
Scopes: `local` (default, private), `--scope project` (writes `.mcp.json`, shared), `--scope user`
(available across projects).

Project `.mcp.json` equivalent:

```json
{
  "mcpServers": {
    "kernveil": {
      "type": "stdio",
      "command": "kernveil",
      "args": ["proxy", "--config", "kernveil.json", "--", "python", "server.py"]
    }
  }
}
```

## Validation performed here

- Argument shape matches KERNVEIL's `proxy` parser (tested).
- No Claude Code binary was executed. The `--` separator rule and `.mcp.json` shape are from
  Anthropic's documentation; they were not machine-validated against a live install.

## Notes and hazards

- A project `.mcp.json` triggers a **client-side approval prompt** the first time it appears.
  That prompt is not a KERNVEIL trust decision; do not conflate them. KERNVEIL still requires
  `kernveil trust enroll` for `require_trust` rules.
- Claude Code normalizes server names; use `kernveil` to keep logs readable.
- If you use `--scope user`, remember it affects every project on the machine. Prefer project scope
  for evaluation.
- Claude Code's HTTP transport cannot be used with KERNVEIL directly (no Streamable HTTP server in
  Mission 01). Use stdio.

## Evaluation procedure (manual)

1. `claude mcp list` → confirm `kernveil` appears and connects.
2. `claude mcp get kernveil` → inspect the resolved command.
3. In a session, `/mcp` → check server status and tool list.
4. Call an unauthorized tool and confirm the client shows the `-32003` reason rather than executing
   it; then enroll the tool and confirm it succeeds.
5. `kernveil audit verify --audit <audit path>`.
