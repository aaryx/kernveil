# MCP Inspector, Antigravity, and unverified clients

Status: Inspector — **DOCUMENTATION VERIFIED / CONFIGURATION VALIDATED / SYNTHETIC PROTOCOL
VERIFIED / REAL RUNTIME: NOT TESTED**. Antigravity — **NOT VERIFIED**.

## MCP Inspector

The Inspector launches a stdio server and gives you a raw JSON-RPC console. Point it at KERNVEIL:

```
npx -y @modelcontextprotocol/inspector kernveil proxy --config kernveil.json -- python server.py
```

Or start `npx @modelcontextprotocol/inspector` and enter:
- Command: `kernveil`
- Arguments: `proxy --config kernveil.json -- python server.py`

This is the most useful client for KERNVEIL evaluation because it shows the exact error objects
(`-32003` policy denial, `-32602` schema rejection, `-32601` capability refusal), which GUI clients
often paraphrase.

Sequence to expect:

1. `initialize` → KERNVEIL relays the upstream result (including upstream `capabilities`, which
   does **not** widen KERNVEIL's capability matrix).
2. `notifications/initialized` → session becomes READY.
3. `tools/list` → catalog published; the response relays the upstream page.
4. `tools/call` for an unauthorized tool → `-32003`, no upstream traffic.
5. `resources/list` → `-32601` even if the upstream advertises resources.
6. `tools/call` for a trusted tool → upstream result, audit chain extended.

Caveat: the Inspector's own "Connect" flow may send `ping` or notifications KERNVEIL supports only
in specific states; if a button appears to do nothing, it is usually a capability outside the
supported set, not a broken connection.

## Antigravity

No official configuration documentation was verified during this mission, and no installation was
attempted. What is known generically:

- If it accepts a stdio command, use the same `command/args` pair as Codex/Claude Code.
- If it only accepts HTTP/SSE URLs, it **cannot** be used with KERNVEIL Mission 01 without an
  external bridge that would bypass the gateway.

Status: **NOT TESTED**, **NOT VERIFIED**. Do not treat this section as an integration guide.

## Other clients

Any MCP client that (a) launches a stdio command and (b) does not require server-initiated requests
(`sampling`, `elicitation`, `roots`) can likely work. Clients that require `sampling` will see it
denied as `-32601`; that is a deliberate Mission 01 boundary, not a defect. There is no universal
compatibility claim.
