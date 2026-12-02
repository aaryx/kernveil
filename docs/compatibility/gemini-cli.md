# Gemini CLI

Status: **DOCUMENTATION VERIFIED** (syntax), **CONFIGURATION VALIDATED**, **SYNTHETIC PROTOCOL
VERIFIED**, **REAL CLIENT RUNTIME: NOT TESTED**.

## Current syntax (as documented by Google)

`gemini mcp add` writes to the project `.gemini/settings.json` (or `~/.gemini/settings.json` with
`-s user`). Equivalent JSON:

```json
{
  "mcpServers": {
    "kernveil": {
      "command": "kernveil",
      "args": ["proxy", "--config", "kernveil.json", "--", "python", "server.py"],
      "cwd": "D:/Project/KERNVEIL",
      "timeout": 30000
    }
  }
}
```

Documented fields include `command`, `args`, `env`, `cwd`, `url` (SSE), `httpUrl` (Streamable HTTP),
`headers`, `timeout` (ms). At least one of `command`, `url`, or `httpUrl` is required; when several
are present the precedence is `httpUrl`, then `url`, then `command`.

## Validation performed here

- KERNVEIL's `proxy` argument form is tested; the JSON keys above are from Gemini CLI's
  configuration reference.
- No Gemini CLI binary was executed, and no model request was made (that would be billable and
  requires the user's authentication).

## Hazards

- Gemini CLI prefixes discovered tools with the server alias (`mcp_kernveil_<tool>`). KERNVEIL sees
  and authorizes the **unprefixed** upstream tool name; do not write policy rules against the
  client-side FQN.
- Gemini CLI may strip schema properties it considers incompatible. That affects what the *model*
  sees, not what KERNVEIL validates, because KERNVEIL validates against the upstream's own schema.
- Because KERNVEIL only speaks stdio, do **not** use `httpUrl`/`url` to point at KERNVEIL.

## Evaluation procedure (manual)

1. `gemini mcp list` (or `/mcp` in-session) to confirm the server is connected.
2. Confirm tool names are prefixed but behaviour still goes through KERNVEIL (`kernveil audit list`
   shows the calls).
3. Denied call check and audit verification as in the other guides.
