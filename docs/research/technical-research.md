# Mission 00 Authoritative Technical Research

**Date:** 2026-11-29  
**Scope:** Targeted verification to resolve Mission 00 architectural, protocol, policy, storage, and supply-chain decisions. Pre-00 and Pre-00.1 repository verification (`docs/skills/external-skill-research.md`) is reused without repetition.

## 1. Go Toolchain & Language Baseline

- **Observed latest stable Go releases (`https://go.dev/dl/?mode=json`):** `go1.27.4` (latest stable) and `go1.26.11` (prior stable).
- **Local host constraint:** Go is not installed on this machine.
- **Module baseline (`go.mod`):** Target `go 1.24.0` (standard library only, `CGO_ENABLED=0`-friendly, compatible with Go 1.24 through 1.27+ toolchains without requiring preview features or C compilers).

## 2. MCP Specification & Go SDK Assessment

- **Official specification (`https://modelcontextprotocol.io/specification/`):** Redirects to revision **`2026-07-28`** (`lifecycle`, `transports`, `server/tools` all verified HTTP 200). Widely deployed prior revisions include `2025-11-25`, `2025-06-18`, and `2025-03-26`.
- **Protocol mechanics verified:**
  - JSON-RPC 2.0 over newline-delimited UTF-8 `stdio` (one JSON object per line, no embedded unescaped newlines, `stdout` strictly reserved for protocol frames, diagnostics on `stderr`).
  - Strict lifecycle: client sends `initialize` (`protocolVersion`, `capabilities`, `clientInfo`) -> server replies with negotiated `protocolVersion`, `capabilities`, `serverInfo` -> client sends `notifications/initialized`.
  - Tool discovery (`tools/list`, paginated via `cursor`/`nextCursor`) and invocation (`tools/call` with `name`, `arguments`, returning `content` and `isError`).
  - Cancellation (`notifications/cancelled` with `requestId`), and JSON-RPC rule that **notifications (absent `id`) never receive responses**.
- **Official Go SDK (`github.com/modelcontextprotocol/go-sdk`) vs Transparent Security Gateway:**
  - `go-sdk` exposes high-level `Server`, `Client`, `StdioTransport`, and `CommandTransport` APIs suited for building MCP servers or clients directly.
  - A **transparent security-mediating proxy** sits in the middle and must inspect raw JSON-RPC bytes before structured deserialization (rejecting duplicate JSON keys, oversized lines, unknown/malformed frames, pre-init calls, colliding request IDs, and unnegotiated server-initiated requests) while preserving raw ID types and logging correlated audit decisions. Implementing a focused, zero-dependency `internal/protocol` + `internal/gateway` layer avoids pulling an evolving SDK's full transitive dependency tree into Mission 00 while staying wire-compatible with `2026-07-28` / `2025-11-25` / `2025-06-18` / `2025-03-26` clients.

## 3. Empirical MCP & Slopsquatting Security Research

1. **He, Patel, Wang (arXiv:`2611.11104`, submitted 8 Nov 2026) — *"Tracing MCP Security Vulnerabilities: Constructing and Analyzing an MCP Security Vulnerability Dataset"*:**
   - Filtered 119 CVE/advisory records through Feb 2026 down to **24 validated MCP vulnerabilities** (96.7% inter-rater agreement).
   - **87.5%** were Critical or High severity; **66.7%** involved injection or path traversal; recurring root causes were insufficient input validation, inadequate access control, and protocol-level gaps.
   - *Design implication:* Gateway mediation must enforce strict structured schema/argument bounds, canonical validation, and default-deny tool authorization rather than trusting upstream servers or client payloads.
2. **Li & Gao (arXiv:`2510.16558`, v1 Oct 2025, v2 Apr 2026) — *"A First Look at the Security Issues in the Model Context Protocol Ecosystem"*:**
   - Analyzed **67,057** MCP servers across 6 public registries; their static tool `MCPInspect` flagged **833** vulnerable servers and **18** with suspicious tool descriptions.
   - Demonstrates two-stage attacks: weak registry vetting allows server hijacking, and attacker-controlled tool metadata manipulates agent invocations when hosts fail to independently verify actions.
   - *Design implication:* Tool names/descriptions/annotations (`readOnlyHint`, `destructiveHint`) are untrusted data; tools must be scoped by `(server_id, tool_name)` and fingerprinted deterministically.
3. **Spracklen et al. (USENIX Security / arXiv) — *"We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs"*:**
   - Evaluated **576,000** code samples across 16 LLMs (Python and JavaScript); observed **19.7%** overall hallucinated package rate (5.2% commercial, 21.7% open-source; >205,000 unique phantom names).
   - *Design implication:* Deterministic registry existence checks, exact ecosystem normalization (PEP 503 for PyPI, npm scope rules), explicit allowlists/denylists, and configurable minimum release-age friction (default 90 days) directly mitigate slopsquatting — while remembering age never equals trust.

## 4. Competitive & Reference Landscape

- **`pipelab-org/pipelock`:** Agent security firewall mediating MCP/HTTP traffic with fail-closed policy checks and signed receipts. Validates the value of out-of-process mediation + tamper-evident audit receipts.
- **`docker/mcp-gateway`:** Container-isolated MCP server launcher/aggregator. Illustrates why MCP proxying (`GATEWAY` mode) and OS/container containment (`CONFINED` mode) are distinct layers that must never be conflated.
- **Policy Engines (`cel-go`, `opa`, `cedar`):** Powerful for rich expressions, but introduce large AST/VM dependency trees (and `cedar` is primarily Rust). Mission 00 adopts a small, deterministic, typed Go policy evaluator with zero external dependencies and explicit deny-overrides-allow algebra.
- **Package Registry APIs:**
  - **PyPI JSON API (`/pypi/<normalized_name>/json`):** Provides `info.name`, `info.version`, `releases[<ver>]` entries with `upload_time_iso_8601` (UTC RFC3339) and `yanked`. Normalize per PEP 503 (`[-_.]+` -> `-`, lowercase).
  - **npm Registry API (`/<encoded_pkg>`):** Provides `name`, `dist-tags`, `versions`, and `time` map (`created`, `modified`, `<version>` ISO 8601 timestamps; note mirrors may omit `time`, which KERNVEIL must treat as `metadata incomplete` rather than `trusted`).
