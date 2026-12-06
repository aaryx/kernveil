# Mission 08.1 Coding-Agent Client Compatibility & 5-Minute Developer Experience Report (`M081-021`, `M081-022`)

**Non-Invasion & Safety Guarantee:** All client checks inspected shipped templates and local binaries strictly read-only (`0` modifications to user home/AppData client configuration files and `0` live LLM/API calls).

---

## 1. Local Toolchain & Shipped Client Templates (`examples/clients/`)

| Tool / Client | Local Binary Probed | Shipped Config Template | Validation Scope | Honest Runtime Status |
|---|---|---|---|---|
| **VS Code** (`code`) | `1.145.2` (`x64`, `code --version`) | Uses stdio MCP `command` / `args` (`kernveil proxy ...`) | Local binary detected + stdio MCP spawn tested via harness | **SYNTHETIC PROTOCOL VERIFIED**; interactive IDE Copilot session **NOT RUN** offline |
| **OpenAI Codex CLI** (`codex`) | `codex-cli 0.172.0` (`codex --version`) | [codex-config.toml](file:///d:/Project/KERNVEIL/examples/clients/codex-config.toml) | `[mcp_servers.filesystem_guarded]` structure reviewed + proxy stdio protocol verified | **SYNTHETIC PROTOCOL VERIFIED**; live API-key model turn **NOT RUN** offline |
| **Claude Desktop / Claude Code** | Not installed locally | [claude-desktop.json](file:///d:/Project/KERNVEIL/examples/clients/claude-desktop.json) | `ConvertFrom-Json` syntax verified + proxy stdio protocol verified | **CONFIGURATION VALIDATED** & **SYNTHETIC PROTOCOL VERIFIED**; desktop app **NOT RUN** |
| **Cursor** | Not installed locally | [cursor-mcp.json](file:///d:/Project/KERNVEIL/examples/clients/cursor-mcp.json) | `ConvertFrom-Json` syntax verified + proxy stdio protocol verified | **CONFIGURATION VALIDATED** & **SYNTHETIC PROTOCOL VERIFIED**; Cursor IDE **NOT RUN** |
| **Gemini CLI** | Not installed locally | [gemini-cli.json](file:///d:/Project/KERNVEIL/examples/clients/gemini-cli.json) | `ConvertFrom-Json` syntax verified + proxy stdio protocol verified | **CONFIGURATION VALIDATED** & **SYNTHETIC PROTOCOL VERIFIED**; CLI LLM session **NOT RUN** |
| **Antigravity** | Global config untouched (`False` on host) | [antigravity-mcp.json](file:///d:/Project/KERNVEIL/examples/clients/antigravity-mcp.json) | `ConvertFrom-Json` syntax verified + proxy stdio protocol verified | **CONFIGURATION VALIDATED** & **SYNTHETIC PROTOCOL VERIFIED**; live UI host session **NOT RUN** |

---

## 2. Live Spawned `kernveil.exe proxy` MCP Stdio Protocol Verification

Executed by spawning the compiled `kernveil.exe proxy --config kernveil.json -- mockmcp.exe` subprocess over OS stdio pipes:

1. **Negotiated MCP Versions (`DefaultConfig`):**
   - `kernveil init` configures `allowed_protocol_versions: ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]`.
   - `initialize` with `"protocolVersion": "2026-07-28"` returned `result` (`"serverInfo":{"name":"kernveil-synthetic-mockmcp","version":"0.1.0"}`).
   - Legacy `"2024-11-05"` failed closed (`code: -32602`, `"unsupported MCP protocolVersion \"2024-11-05\""`), confirming fail-closed version gating unless an operator explicitly opts `2024-11-05` into `gateway.allowed_protocol_versions`.
2. **Trust-Bound Execution & Default-Deny Enforcement:**
   - Enrolled `fs_read` via `kernveil trust enroll` -> `tools/call` `fs_read` executed cleanly (`"isError":false`).
   - Unenrolled `shell_exec` -> `tools/call` returned `{"code":-32003,"message":"policy denied tool \"shell_exec\" (POLICY_DEFAULT_DENY)"}` without reaching upstream.
   - `kernveil audit verify --json` verified all `4` session/call audit records (`"valid": true`, `"head_hash": "b79e20b1d7ee415493c21c59d7c845b6f8d77891ead62b5df496fc22396b55bd"`).
3. **Cross-Client Offline Demo Script ([examples/demo/demo.ps1](file:///d:/Project/KERNVEIL/examples/demo/demo.ps1)):** Executed end-to-end (`exit=0`, `DEMO COMPLETED SUCCESSFULLY (offline)`), including live rooted Sigstore `PROVENANCE_VERIFIED_TRUSTED_SIGNER` check.

---

## 3. Timed 7-Step 5-Minute Developer Onboarding Workflow (`M081-022`)

Executed end-to-end inside a clean temporary directory on Windows `amd64` with compiled `kernveil.exe` + `mockmcp.exe`:

| Step | CLI Invocation | Exit Code | Wall Time |
|---|---|---:|---:|
| 1 | `kernveil version --json` | `0` | `234 ms` |
| 2 | `kernveil doctor --json` | `0` | `23 ms` |
| 3 | `kernveil init --output kernveil.json` | `0` | `23 ms` |
| 4 | `kernveil tools list --config kernveil.json --json -- mockmcp.exe` | `0` | `199 ms` |
| 5 | `kernveil trust enroll --trust .kernveil/trust.json --server ... --tool fs_read --fingerprint ...` | `0` | `27 ms` |
| 6 | `kernveil policy validate --config kernveil.json --json` | `0` | `19 ms` |
| 7 | `kernveil proxy --config kernveil.json -- mockmcp.exe` + `kernveil audit verify --json` | `0` | `78 ms` |
| **Total** | **Full 7-step local onboarding + live stdio proxy audit** | **`0`** | **`738 ms`** (< 1s) |

**DevEx Improvement Applied:** Aligned `cmd/kernveil-release` default `--version` flag from `"v0.7.0-rc.1"` to `"v0.8.0-rc.1"` ([main.go](file:///d:/Project/KERNVEIL/cmd/kernveil-release/main.go#L28)) so release helpers stay aligned with the current baseline.
