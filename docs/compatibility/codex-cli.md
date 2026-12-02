# Codex CLI

Status: **DOCUMENTATION VERIFIED** (syntax), **CONFIGURATION VALIDATED**, **SYNTHETIC PROTOCOL
VERIFIED**, **REAL CLIENT RUNTIME: NOT TESTED**.

## Current syntax (as documented by OpenAI)

Codex stores MCP servers in `~/.codex/config.toml` (or a project-scoped `.codex/config.toml` in
trusted projects). A stdio server is a table:

```toml
[mcp_servers.kernveil]
command = "kernveil"
args = ["proxy", "--config", "D:/Project/KERNVEIL/kernveil.json", "--", "python", "server.py"]
```

Environment forwarding is explicit via `env_vars` (names read from the environment Codex runs in):

```toml
[mcp_servers.kernveil]
command = "kernveil"
args = ["proxy", "--config", "kernveil.json", "--", "npx", "-y", "some-mcp-server"]
env_vars = ["PATH", "SystemRoot"]
```

CLI equivalent:

```
codex mcp add kernveil -- kernveil proxy --config kernveil.json -- npx -y some-mcp-server
```

## Why this shape

- Codex launches `kernveil`, not the upstream. KERNVEIL then launches the upstream with
  `execution.command`/`args` from its own config; the `--` arguments are the upstream command the
  proxy was started with. Keep them identical to the KERNVEIL config to avoid confusion.
- Codex's own `enabled_tools`/`disabled_tools` and approval modes are **client-side** controls.
  They do not replace KERNVEIL policy; keep them permissive enough not to mask KERNVEIL denials
  during evaluation, or you will see Codex's result instead of the gateway's reason code.

## Validation performed here

- The `kernveil proxy --config <file> -- <cmd...>` argument form is parsed and exercised by
  `TestCLI_CoreCommandsAndNoSilentOverwrite` and the synthetic subprocess tests.
- No Codex binary was executed; the TOML keys come from OpenAI's documentation and were not
  machine-validated against a live Codex install.

## Evaluation procedure (manual)

1. Add the table above to a **throwaway** config, or pass `--config` if your Codex build supports
   a config override.
2. Start Codex and run `/mcp` to confirm `kernveil` is listed.
3. Ask the model to call one synthetic tool and confirm a `DENY` reason appears for an
   unauthorized tool, and an `ALLOW` plus upstream result for an enrolled one.
4. Run `kernveil audit verify` and confirm the chain.

## Known friction

- Codex may start servers in parallel and apply startup timeouts; a cold KERNVEIL start plus
  upstream handshake must finish inside that timeout.
- If Codex reports a tool list but calls fail with `-32601`, the client is attempting a capability
  KERNVEIL denies (resources/prompts/sampling). That is intended, not a configuration error.
