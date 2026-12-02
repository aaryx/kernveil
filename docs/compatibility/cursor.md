# Cursor

Status: **DOCUMENTATION VERIFIED** (syntax), **CONFIGURATION VALIDATED**, **SYNTHETIC PROTOCOL
VERIFIED**, **REAL CLIENT RUNTIME: NOT TESTED**.

## Current syntax

Project-scoped `.cursor/mcp.json`, or user-scoped `~/.cursor/mcp.json`:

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

`type: "stdio"` is explicit in Cursor's documented examples; omit it only if your build accepts
command-only entries.

## Validation performed here

- The command/args pair is exactly what KERNVEIL's `proxy` subcommand accepts (tested).
- No Cursor binary was executed; the `.cursor/mcp.json` shape is from Cursor's documentation.

## Hazards

- Cursor shows a per-tool approval UI with an "always allow" option. Enabling it defeats the point
  of the gateway's human-in-the-loop evidence: KERNVEIL will still deny, but you lose the prompt
  that shows *why* a tool was requested.
- Cursor's MCP panel may cache the tool list for a session. After a metadata change and
  re-enrollment, restart the server entry so the client re-reads the catalog.
- Cursor's remote/SSE MCP entries are not compatible with KERNVEIL Mission 01 (stdio only).

## Evaluation procedure (manual)

1. Open the MCP settings panel and confirm `kernveil` shows a green/connected state.
2. Confirm the tool list matches `kernveil tools list --config kernveil.json -- ./<upstream>`.
3. Attempt an unauthorized call; confirm the error surfaces Cursor-side and no upstream side effect
   occurs (use a synthetic upstream that records calls).
4. Verify the audit chain afterwards.
