# Client Compatibility

KERNVEIL is a **stdio MCP server from the client's point of view**: the client launches
`kernveil proxy`, and KERNVEIL launches the real upstream server. Every guide therefore configures
the client with the same shape:

```
command: kernveil
args:    ["proxy", "--config", "<path to kernveil.json>", "--", "<upstream-command>", "<args...>"]
```

KERNVEIL itself does **not** speak Streamable HTTP in Mission 01. Clients that only support HTTP
URLs need a local bridge that KERNVEIL does not mediate; such a setup is explicitly unsupported
here because it would bypass the gateway.

## Status vocabulary (do not blur these)

| Status | Meaning |
| --- | --- |
| **DOCUMENTATION VERIFIED** | Syntax taken from the vendor's current official docs and quoted here. |
| **CONFIGURATION VALIDATED** | The exact snippet was checked against KERNVEIL's argument parsing (not against the client binary). |
| **SYNTHETIC PROTOCOL VERIFIED** | KERNVEIL's behaviour with a synthetic stdio upstream, exercised by this repository's tests. |
| **REAL CLIENT RUNTIME VERIFIED** | A real client was launched against KERNVEIL and completed initialize/tools/call. |
| **NOT TESTED** | No claim. |

> **Mission 08 Host Observation:** `codex-cli 0.172.0` (`codex mcp add --help`) was verified locally on this workstation alongside JSON schema parsing of all 4 `.json` snippets (`antigravity-mcp.json`, `claude-desktop.json`, `cursor-mcp.json`, `gemini-cli.json`); live LLM/API-key client invocations remain `NOT TESTED` offline. Notice that Streamable HTTP (`ADR-0024`) remains deferred to `v0.9.0+`. See [examples/demo/](../../examples/demo/README.md) for the offline runnable demo.

## Matrix

| Client | Doc status | Config validated | Synthetic protocol | Real runtime |
| --- | --- | --- | --- | --- |
| Codex CLI | DOCUMENTATION VERIFIED | CONFIGURATION VALIDATED | SYNTHETIC PROTOCOL VERIFIED | **NOT TESTED** |
| Claude Code | DOCUMENTATION VERIFIED | CONFIGURATION VALIDATED | SYNTHETIC PROTOCOL VERIFIED | **NOT TESTED** |
| Cursor | DOCUMENTATION VERIFIED | CONFIGURATION VALIDATED | SYNTHETIC PROTOCOL VERIFIED | **NOT TESTED** |
| Gemini CLI | DOCUMENTATION VERIFIED | CONFIGURATION VALIDATED | SYNTHETIC PROTOCOL VERIFIED | **NOT TESTED** |
| MCP Inspector | DOCUMENTATION VERIFIED | CONFIGURATION VALIDATED | SYNTHETIC PROTOCOL VERIFIED | **NOT TESTED** |
| Antigravity | **NOT VERIFIED** | NOT TESTED | SYNTHETIC PROTOCOL VERIFIED | **NOT TESTED** |

**No universal compatibility is claimed.** No real client was executed in this environment: that
requires authenticated model sessions and, for several clients, interactive approval that would
also mean sending data to a third party. The synthetic protocol layer is verified by this
repository's own tests; that is a different claim.

## Shared safety guidance

- Use a **dedicated config** and a **dedicated synthetic upstream** for evaluation. Do not point a
  new client at production MCP servers while testing.
- Do **not** enable blanket "always allow" tool approval in the client; KERNVEIL already decides,
  and client auto-approval defeats the audit trail's human context.
- Do not add credentials to client config files. KERNVEIL passes an allowlisted environment only.
- Trust enrollment is a KERNVEIL CLI action (`kernveil trust enroll`), never a client action.

## Minimal end-to-end evaluation

1. Build: `go build -o kernveil ./cmd/kernveil` and `go build -o mockmcp ./testdata/mockmcp`.
2. `kernveil tools list --config kernveil.json -- ./mockmcp` to see discovered tools and
   fingerprints.
3. `kernveil trust enroll --trust .kernveil-trust/trust.json --server <id> --tool <name> --fingerprint <hex>`
   for each tool you intend to authorize.
4. Configure the client to run `kernveil proxy --config kernveil.json -- ./mockmcp`.
5. Verify `kernveil audit verify --audit .kernveil-audit/audit.jsonl` after the session.
