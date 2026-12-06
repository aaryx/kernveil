# KERNVEIL Mission 09 — MCP Protocol Conformance & Client Compatibility Matrix

**Tasks Covered:** `Task 13` (Conformance Suite & Tooling Assessment), `Task 14` (MCP Protocol Edge-Case Matrix), `Tasks 15–18` (Real Client & Config Compatibility)  
**Honesty Vocabulary:**  
- **`RUNTIME VERIFIED`** — Executed end-to-end against compiled KERNVEIL binary (`kernveil.exe proxy`) or `-race` Go protocol harness against live subprocess / wire streams.  
- **`DOCUMENTATION VERIFIED`** — Official client documentation & schema/CLI syntax inspected alongside shipped config files.  
- **`PARTIALLY VERIFIED`** — Local client binary/CLI flag surface & JSON config parsed cleanly without executing an authenticated billable LLM turn.  
- **`UNSUPPORTED`** — Architectural non-support (fails closed).  
- **`BLOCKED`** / **`NOT TESTED`** — External dependency or uninstalled binary prevented live execution.

---

## 1. Upstream Conformance Tooling Assessment (`Task 13`)

| Upstream Artifact | Latest Version Reviewed | Applicability to KERNVEIL (`v0.8.0-rc.2` / M09) |
|---|---|---|
| **`modelcontextprotocol/conformance`** | `v0.1.16` (`2026-03-27`) | **Server suite `BLOCKED` by transport mismatch (`ADR-0024`):** Upstream conformance `server` target requires a Streamable HTTP endpoint (`--url http://.../mcp`), whereas KERNVEIL deliberately mediates stdio MCP frames only (`kernveil proxy`). Not executed against a live HTTP endpoint; instead, Go conformance tests directly cover the wire protocol contract below. |
| **`modelcontextprotocol/go-sdk`** | `v1.9.0` (`2026-11-30`) | **Alignment Confirmed:** `go-sdk v1.9.0` confirms `2026-07-28` remains the latest MCP revision and highlights identical wire-hardening invariants (exact JSON number IDs, read-boundary-independent `MaxLineLength`, strict error codes). |
| **`modelcontextprotocol/inspector`** | `2.18.0` (`2026-12-05`) | Documented as an interactive operator diagnostic aid only, not an automated security/conformance oracle. |

---

## 2. Verified Protocol Conformance Matrix (`Task 14`)

Executed under `-race` in `TestMission09_MCPProtocolConformanceMatrix` (`internal/gateway/mcp_conformance_m09_test.go`), `gateway_m09_test.go`, and compiled `kernveil.exe proxy` <-> `mockmcp.exe`:

| Conformance Area | Verified Behaviors | Evidence Status |
|---|---|---|
| **Initialization & Versions** | Default allowlist accepts `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`; rejects `2024-11-05` (`-32602`) unless explicitly configured; rejects pre-init `tools/*` (`-32600`) and duplicate `initialize`. | **`RUNTIME VERIFIED`** |
| **JSON-RPC 2.0 ID & Framing** | Preserves exact JSON numbers (`99999999999999991` without `float64` rounding); separates string `"10"` vs numeric `10` correlation keys; rejects batch arrays, duplicate JSON keys, invalid UTF-8, trailing bytes (`-32700` with `id:null`), and oversized frames (`ErrFrameTooLarge`). | **`RUNTIME VERIFIED`** |
| **Capability Firewall** | Mediates `initialize`, `ping`, `tools/list`, `tools/call`; denies unmediated client requests (`resources/list`, `resources/read`, `prompts/list`, `completion/complete` -> `-32601`); denies & audits server-initiated requests (`sampling/createMessage`, `elicitation/create`, `roots/list` -> `SERVER_INITIATED_REQUEST_DENIED`). | **`RUNTIME VERIFIED`** |
| **Discovery, Pagination & Drift** | Multi-page `nextCursor` capped by `MaxPages`/`MaxTools`; `notifications/tools/list_changed` sets `CATALOG_STALE` fail-closed (`D-06-01`); background pagination cancels cleanly on session shutdown (`D-09-03`). | **`RUNTIME VERIFIED`** |
| **Tool Arguments & Outcomes** | Validates arguments against bounded JSON Schema subset (`-32602`); blocks omitted/`null` bypass on implicit-object `required` schemas (`D-09-01`); preserves upstream `isError: true` vs `-32003` policy denial; closes interrupted `CLAIMED` approvals into `OUTCOME_UNKNOWN` (`D-09-02`). | **`RUNTIME VERIFIED`** |
| **Cancellation & Notifications** | Forwards in-flight `notifications/cancelled` with mapped upstream ID; ignores late duplicate cancels safely; drops unexpected client notifications without emitting any JSON-RPC response. | **`RUNTIME VERIFIED`** |

---

## 3. Real-World Client Integration Matrix (`Tasks 15–18`)

No user home client configs (`~/.codex`, `~/.claude`, `~/.cursor`, `~/.gemini`) were modified and zero billable/authenticated LLM turns were invoked offline.

| MCP Client / Transport | Local Probe Observed | Shipped Config Check | Runtime Mediation Verdict | Status |
|---|---|---|---|---|
| **Stdio Proxy (`kernveil.exe proxy` <-> `mockmcp.exe`)** | Compiled Go binaries on Windows 11 (`kernveil.exe` + `mockmcp.exe`) + WSL2 `TestConfinedMCPGateway_EndToEnd` (`confinedmcp`) | `configs/kernveil.example.json`, `init --output` starter config | Live `initialize` -> `notifications/initialized` -> `tools/list` -> default-deny `-32003` -> `audit verify --audit` (`valid: true`, `record_count: 2`). | **`RUNTIME VERIFIED`** |
| **OpenAI Codex CLI** | `codex-cli 0.172.0` (`codex mcp --help` verified stdio server registration command exists) | [examples/clients/codex-config.toml](../../examples/clients/codex-config.toml), [codex-cli.md](codex-cli.md) | CLI syntax & TOML stdio stanza verified; no authenticated live LLM model turn run offline. | **`PARTIALLY VERIFIED`** |
| **VS Code** | `code 1.145.2` installed locally | Command/stdio shape (`kernveil proxy --config ... -- ...`) compatible with VS Code stdio MCP server entries | Binary present; no live interactive IDE session executed. | **`PARTIALLY VERIFIED`** |
| **Claude Code / Desktop** | `claude` CLI `NOT_INSTALLED` locally | [examples/clients/claude-desktop.json](../../examples/clients/claude-desktop.json) valid JSON (`mcpServers`); [claude-code.md](claude-code.md) flag reference fixed (`--audit`) | Stdio JSON snippet parsed cleanly; live client session not run. | **`DOCUMENTATION VERIFIED`** / **`NOT TESTED`** (live binary) |
| **Cursor** | `cursor` binary `NOT_INSTALLED` locally | [examples/clients/cursor-mcp.json](../../examples/clients/cursor-mcp.json) valid JSON (`mcpServers`); [cursor.md](cursor.md) | Stdio JSON snippet parsed cleanly; live client session not run. | **`DOCUMENTATION VERIFIED`** / **`NOT TESTED`** (live binary) |
| **Gemini CLI** | `gemini` CLI `NOT_INSTALLED` locally | [examples/clients/gemini-cli.json](../../examples/clients/gemini-cli.json) valid JSON (`mcpServers`); [gemini-cli.md](gemini-cli.md) | Stdio JSON snippet parsed cleanly; live client session not run. | **`DOCUMENTATION VERIFIED`** / **`NOT TESTED`** (live binary) |
| **Antigravity MCP Config** | Config template only (`antigravity-mcp.json` parsed valid JSON) | [examples/clients/antigravity-mcp.json](../../examples/clients/antigravity-mcp.json) | Stdio JSON snippet parsed cleanly; no live interactive Antigravity MCP host loop run in this offline test harness. | **`DOCUMENTATION VERIFIED`** / **`NOT TESTED`** (live loop) |
| **Streamable HTTP / Remote URL Clients** | Architecture bound in [ADR-0024](../adr/ADR-0024-streamable-http-deferral-and-m08-contract.md) | No HTTP listener (`kernveil proxy` is stdio-only) | Fail-closed intentional non-support; unmediated HTTP bridges bypass KERNVEIL and are unsupported. | **`UNSUPPORTED`** |
