# KERNVEIL Mission 09 — External Security, Standards & Tooling Landscape

**Date Verified:** `2026-12-06`  
**Methodology:** Direct verification against official specifications, standards bodies, and live GitHub repository release metadata (`gh api` + primary-domain web queries). Untrusted third-party blogs or unverified secondary claims were excluded from normative design conclusions.

---

## 1. Verified Upstream Specification & Security Tool Releases

| Ecosystem / Tool | Repository / Authority | Latest Verified Version / Tag | Published Date (UTC) | KERNVEIL Alignment & Mission 09 Action |
|---|---|---|---|---|
| **MCP Specification** | `modelcontextprotocol.io/specification/` | **`2026-07-28`** | Spec rev `2026-07-28` | KERNVEIL pins `2026-07-28` default with explicit backward negotiation (`2025-11-25`, `2025-06-18`, `2025-03-26`, optional `2024-11-05` opt-in). |
| **MCP Official Go SDK** | `modelcontextprotocol/go-sdk` | **`v1.9.0`** | `2026-11-30T13:31:37Z` | Confirms `2026-07-28` remains latest negotiated spec revision; SDK hardened stdio `MaxLineLength`, JSON number precision, and same-origin HTTP redirects (aligned with KERNVEIL's `internal/protocol`, `internal/schema`, `internal/netguard`). |
| **MCP Inspector** | `modelcontextprotocol/inspector` | **`2.18.0`** | `2026-12-05T03:12:16Z` | Interactive inspection utility only; not an automated certification oracle. |
| **MCP Conformance Suite** | `modelcontextprotocol/conformance` | **`v0.1.16`** | `2026-03-27T18:47:47Z` | Server suite targets `--url <http://.../mcp>` (Streamable HTTP) with suites `core`/`extensions`/`backcompat`/`auth`/`metadata`/`draft`. KERNVEIL is stdio-only (`ADR-0024`), so Go conformance matrix tests must directly verify stdio wire semantics. |
| **Sigstore Go Verifier** | `sigstore/sigstore-go` | **`v1.4.1`** | `2026-11-22T19:00:19Z` | Pinned in KERNVEIL `go.mod` (`v1.4.1` is current latest release). |
| **`govulncheck`** | `golang/vuln` | Tag `v1.10.0` (release `v1.1.4`) | — (`v1.10.0` in `.tools` & CI) | Current symbol-level analyzer for Go `1.27.4` in `verify.ps1` and CI. |
| **`gosec`** | `securego/gosec` | **`v2.30.0`** | `2026-10-23T09:22:19Z` | Pinned exact version in CI and `.tools\bin` (`0` unexcluded findings). |
| **`gitleaks`** | `gitleaks/gitleaks` | **`v8.30.1`** | `2026-03-21T02:17:58Z` | Pinned by commit SHA in `.github/workflows/ci.yml` (`gitleaks-action v3.0.0`). |
| **`actionlint`** | `rhysd/actionlint` | **`v1.7.12`** | `2026-03-30T17:49:21Z` | Pinned in `.tools\bin` and CI (`exit 0`). |
| **`osv-scanner`** | `google/osv-scanner` | **`v2.7.1`** | `2026-11-09T04:15:04Z` | Reference OSV CLI; KERNVEIL's `internal/vuln` queries `https://api.osv.dev/v1/query` (`Go`/`PyPI`/`npm`) with fail-closed `netguard`. |
| **OpenSSF Scorecard** | `ossf/scorecard` | **`v5.7.0`** | `2026-11-19T03:18:48Z` | Reference checks mapped honestly in Phase I (Task 31). |
| **`golangci-lint`** | `golangci/golangci-lint` | **`v2.15.0`** | `2026-10-16T11:33:37Z` | Tracked upstream linter baseline alongside `go vet`, `gosec`, `govulncheck`. |

---

## 2. Threat Frameworks & Protocol Security Developments

### 2.1 MCP Specification Security Focus (`2026-07-28`) & `go-sdk v1.9.0` Hardening
- **OAuth 2.1 / DCR & Proxy Confused Deputy:** MCP `2026-07-28` prioritizes OAuth 2.1 / structured client metadata and explicitly warns against proxy confused-deputy forwarding of downstream tokens to upstream servers and unchecked permission inheritance on local MCP servers.
  - *KERNVEIL Mapping:* KERNVEIL avoids proxy credential forwarding altogether, binds local approvals to single-use action-digest capabilities (`internal/capabilitytoken`), keeps stdio-only transport (`ADR-0024`), and refuses ambient host environment inheritance + protected `.kernveil-*` credential stores inside `CONFINED` children (`HostContext`).
- **Wire & Parser Hardening Parallels (`go-sdk v1.9.0`):** Exact JSON number handling (no `float64` precision loss on JSON-RPC IDs), strict bounded stdio frame lengths independent of partial reads, cross-origin HTTP redirect blocking, and hiding disabled capabilities match existing KERNVEIL defenses (`protocol.ReadLineBounded` + `IDKey()`, `schema`/`fingerprint`, `netguard`, `capability`). Edge-case validation across partial reads and invalid capability flags remains active in Phase B/D testing.

### 2.2 OWASP Top 10 for Agentic Applications (2026) & OWASP MCP Top 10
- **OWASP Agentic Top 10 (`ASI01`–`ASI10`):** Covers Agent Goal Hijack (`ASI01`), Tool Misuse (`ASI02`), Identity & Privilege Abuse (`ASI03`), Agentic Supply Chain (`ASI04`), Unexpected Code Execution (`ASI05`), Context Poisoning (`ASI06`), Inter-Agent Communication (`ASI07`), Cascading Failures (`ASI08`), Human-Agent Trust Exploitation (`ASI09`), and Rogue Agents (`ASI10`).
- **OWASP MCP Top 10 (`MCP01`–`MCP10`):** Maps directly to `MCP01` Token Mismanagement/Secret Exposure (`keyring` purpose isolation + `audit` recursive redaction), `MCP02` Scope Creep (default-deny `policy` + single-use capabilities), `MCP03` Tool Poisoning (schema/catalog pinning + `tools/list_changed` invalidation + ignoring mutable server hints), `MCP04` Supply Chain (`EvaluatePlanMeta`, strict offline install, `TrustRootStore` rooted Sigstore, `netguard`), `MCP05` Command Injection (`exec` without shell + `CONFINED` seccomp/Landlock/namespaces), `MCP07`/`MCP08` Authz & Audit, and `MCP09` Shadow MCP Servers (explicit server config + `tooltrust` pinning).
- **Important Non-Claim (`ASI01`/`ASI06`/`MCP06`):** Prompt injection embedded *inside authorized tool response text* or benign-looking authorized tool arguments is not prevented by deterministic regex/ML filters because KERNVEIL deliberately runs zero runtime ML/LLM inspection; deterministic schema + policy + human single-use approval + OS confinement limit blast radius rather than semantic intent classification.

### 2.3 MITRE ATLAS Agentic Techniques
- **`AML.T0051` (LLM Prompt Injection), `AML.T0110` (AI Agent Tool Poisoning), `AML.T0085`/`AML.T0086` (Exfiltration via Tool Invocation):** Mitigated structurally by treating server docstrings/annotations (`readOnlyHint`, `destructiveHint`) as untrusted display data, fail-closed schema binding (`TOOL_SCHEMA_DRIFT_DENIED`), network namespaces on confined servers (`net` namespace = zero outbound network egress), and bounded workspace paths (`Landlock` + `os.Root`).

---

## 3. Supply-Chain, Provenance & OS Confinement Standards

- **SLSA (`slsa.dev`, v1.0 / v1.1 / v1.2):** `v1.2` (approved late 2025) formalizes the Source Track alongside the Build Track (`Build L0–L3`, `https://slsa.dev/provenance/v1`). KERNVEIL release workflows (`actions/attest-build-provenance`) produce GitHub SLSA Build L3 attestations over release archives, SBOMs, and `SHA256SUMS`; `internal/provenance` parses `v1` predicates and validates expected builder/workflow/source-repository claims via `sigstore-go`.
- **NIST SSDF (`SP 800-218 v1.1` + `SP 800-218A`):** Practices `PO` (toolchain isolation), `PS` (signed releases + SBOMs + repository protection), `PW` (static analysis, fuzzing, vuln scanning), and `RV` (OSV + defect closure) align directly with KERNVEIL release engineering and CI gates.
- **OSV (`osv.dev` v1 API):** `Go`, `PyPI`, and `npm` ecosystems mapped in `internal/vuln` (`POST /v1/query`), preserving scanner/network error distinction (`VulnUnavailable`) so network outages fail closed when required by policy.
- **Linux Kernel Security (`docs.kernel.org/security/`):** Landlock ABI versioning (`landlock_create_ruleset`), seccomp-BPF (`PR_SET_NO_NEW_PRIVS`, architecture verification), and unprivileged namespaces remain orthogonal defense-in-depth layers; architecture-specific seccomp audit numbers (`AUDIT_ARCH_X86_64` vs `AUDIT_ARCH_AARCH64`) require explicit review in Phase C (`Task 09`–`Task 10`) before enabling `linux/arm64` confinement.
