# KERNVEIL Threat Model (Mission 00)

**Methodology:** STRIDE + Misuse-Case Analysis (NIST SP 800-207 / OWASP MCP Top 10 alignment)  
**Scope:** Mission 00 `GATEWAY` (stdio MCP mediator), deterministic policy engine, PyPI/npm metadata gatekeeper, and durable local audit journal.

## 1. Protected Assets

1. **Host & Workspace Resources** reachable via upstream MCP tools (files, repositories, credentials, environment variables).
2. **Policy & Configuration Integrity** (`kernveil.json` policy rules, mode selection, resource limits).
3. **Authorization Decision Integrity** (default-deny, deny-overrides-allow, fail-closed guarantees).
4. **Audit Evidence Integrity & Availability** (hash-chained audit log recording authorization, dispatch, and outcome).
5. **Client & Gateway Process Stability** (bounded memory, bounded concurrency, clean stdio framing).

## 2. Principals, Trusted Components, and Untrusted Components

| Entity | Classification | Trust Assumptions & Risks |
|---|---|---|
| **Local Operator / Admin** | **Trusted (Root of Trust)** | Controls host OS, binary, and `kernveil.json`. Local admin compromise is out of scope for userspace controls. |
| **KERNVEIL Core Binary** | **Trusted Computing Base (TCB)** | Executes policy evaluation, MCP framing/correlation, mandatory pre-dispatch audit commit, and HTTP metadata fetching. |
| **Autonomous Coding Agent (MCP Client)** | **Untrusted** | May be prompt-injected, hallucinate packages, send malformed JSON-RPC, race cancellations, or invoke unauthorized tools. |
| **Upstream MCP Server** | **Partially Trusted / Potentially Compromised** | Authorized tools run in upstream server process; server may return malformed frames, unexpected server-initiated requests, misleading `readOnlyHint` annotations, or mutate tool schemas (`tools/list` rug-pull). In `GATEWAY` mode, upstream process is NOT OS-confined. |
| **Package Registries & Network** | **Untrusted External Input** | May return HTTP 404/429/5xx, incomplete `time` fields, redirects to unintended hosts, oversized bodies, or compromised package metadata. |
| **Audit Storage Filesystem** | **Local Host Storage** | Trusted only to the extent the local OS/user protects files from concurrent unprivileged tampering; local admin/same-user processes outside `CONFINED` mode can modify disk files. |

## 3. STRIDE Threat Matrix

| ID | Category | Threat Actor / Failure Source | Entry Point & Attack Path | Impact | Mission 00 Mitigation | Residual Risk |
|---|---|---|---|---|---|---|
| **T-01** | **Spoofing** | Malicious/compromised MCP server | Server emits response with another request's ID or sends server-initiated request (`sampling/createMessage`, `roots/list`) | Confused-deputy execution or response hijacking | Separate client-to-upstream correlation map; reject orphan/duplicate IDs; block unsupported server-initiated requests fail-closed | Upstream server still controls content of valid responses to authorized calls |
| **T-02** | **Tampering** | Compromised MCP server or prompt injection | Tool description/annotations (`readOnlyHint: true`) attempt to disguise destructive tool, or `tools/list` schema changes mid-session | Unauthorized destructive execution | Ignore `annotations` for authorization; bind tool identity to `(server_id, tool_name)` + compute SHA-256 canonical schema fingerprint and detect drift | Static fingerprint cannot prove remote server implementation stayed unchanged (`limitations.md`) |
| **T-03** | **Tampering** | Untrusted config / developer typo | Corrupted config, unknown security field (`"default_action": "allw"`), or conflicting allow+deny rules | Accidental permissive fallback | Strict JSON decoding (`DisallowUnknownFields`, duplicate-key rejection), schema version check, fail-closed startup, deterministic deny-overrides-allow | Operator with write access to config can intentionally weaken policy |
| **T-04** | **Tampering / Repudiation** | Malicious agent or crash | Agent triggers tool before audit record is persisted, or crash leaves ambiguous outcome, or local disk edit alters log | Unaudited privileged action or undetected log edit | Mandatory synchronous `fsync` audit commit (`AUTHORIZED_PRE_DISPATCH`) *before* upstream dispatch; fail closed on audit error; SHA-256 domain-separated hash chain + distinct `DISPATCHED`/`SUCCEEDED`/`FAILED`/`UNKNOWN` states | Local hash chain without external checkpoint cannot detect tail truncation or full rewrite by same-user/admin |
| **T-05** | **Info Disclosure** | Secret leakage into audit/stdout | Tool arguments or errors contain API keys/tokens logged to audit or printed to MCP `stdout` | Credential leakage or protocol framing corruption | Redact sensitive keys/patterns (`token`, `secret`, `password`, `authorization`, `api_key`, `private_key`) before audit hashing/writing; never store raw full tool args by default; reserve `stdout` strictly for MCP frames | Arbitrary non-labeled secrets in custom strings may evade heuristic key redaction |
| **T-06** | **Denial of Service** | Malformed client/server or registry | Oversized JSON lines, deep JSON nesting, infinite tool-call flood, slow/hung upstream, oversized PyPI/npm HTTP body | Memory exhaustion, goroutine leak, hung gateway | Hard `MaxMessageBytes`, JSON depth cap, `MaxInFlightRequests` semaphore, per-request deadlines, bounded HTTP `LimitReader`, `exec.Cmd` process-group/timeout cleanup | Subprocess grandchildren on Windows or non-confined Linux depend on OS job/pgid behavior |
| **T-07** | **Elevation of Privilege** | Hallucinating agent / attacker publisher | Agent requests nonexistent slopsquatted package, newly published Trojan (<90d), or registry redirects to malicious host | Supply-chain compromise if installed later | Non-installing PyPI/npm metadata gatekeeper: PEP 503 / npm normalization, explicit deny/allow lists, age threshold (90d default), redirect host pinning, fail-closed on registry errors | Mission 00 checks metadata only; does not intercept `pip`/`npm` directly (Mission 02) or verify artifact digests/provenance |
| **T-08** | **Elevation of Privilege** | Direct agent bypass | Agent uses local shell/FS/network directly instead of MCP gateway | Complete bypass of `GATEWAY` mode | Document explicitly that `GATEWAY` mediates only MCP traffic routed through it; OS containment awaits `CONFINED` mode (Mission 03) | **Unmitigated outside gateway** until Mission 03 Linux confinement |

## 4. Out-of-Scope Threats (Mission 00)

- Local administrator (`root` / Windows Administrator) or same-user process modifying `kernveil`, `kernveil.json`, or the audit log file directly.
- Direct filesystem, terminal, or network actions by an autonomous agent outside the `kernveil proxy` channel (deferred to Mission 03 `CONFINED` mode).
- Kernel/hardware vulnerabilities, physical access, and compromised upstream package-maintainer accounts on aged packages.

## 5. Mission 01 threat additions (MCP tool integrity and trust)

Methodology unchanged: STRIDE + misuse cases, aligned with OWASP MCP Top 10 categories
(tool poisoning, excessive agency, rug pulls, confused deputy).

| ID | Category | Attack path | Mission 01 mitigation | Residual risk |
| --- | --- | --- | --- | --- |
| **T-09** | Tampering / Spoofing | **Tool-poisoning rug pull:** server advertises benign `read` metadata, then changes schema/description to widen what the agent will send | Immutable catalog generations; fingerprint per definition; `TOOL_METADATA_DRIFT` audit; `require_trust` denies until re-enrolled | Behaviour can change without metadata change; a re-enrolled malicious schema is trusted by operator decision |
| **T-10** | Elevation of Privilege | **Cross-server tool-name confusion:** attacker server exposes `fs_read` identical to a trusted one | Fingerprint binds `server_id`; catalog and trust are scoped `(server_id, tool_name)`; policy rules may pin `server_id` | A wildcard `server_id` rule is an explicit operator choice; documented |
| **T-11** | Spoofing | Upstream sets `serverInfo.name` to a trusted server's name | `serverInfo` is recorded, never used for authorization | None for authorization; log spoofing remains possible (diagnostic only) |
| **T-12** | Elevation of Privilege | **Capability smuggling:** server advertises `sampling`/`resources` and asks the client to use them | Capability matrix denies unsupported methods with `-32601`; server-initiated requests are never forwarded | None within the mediated channel |
| **T-13** | Tampering | **Trust-store tampering:** attacker edits `trust.json` to mark a malicious tool trusted | Digest-protected document; corruption → `UNAVAILABLE` (deny all); no silent overwrite | Attacker who can also recompute the digest (same-user write) succeeds — config/trust signing is Mission 02/05 |
| **T-14** | Denial of Service | **Catalog flooding / pagination loop:** server returns endless pages or huge schemas | `catalog.max_tools`, `max_schema_bytes`, `max_description_bytes`, `max_total_bytes`, `max_pages`; failed refresh retains previous snapshot | CPU spent on rejected refresh (bounded per page) |
| **T-15** | Tampering | **Schema-confusion argument smuggling:** send arguments the tool's schema never sanctioned | Bounded schema subset rejects before policy and dispatch; unsupported keywords refuse the schema entirely | Upstream may still act on authorized calls; schema is not a behavioural sandbox |
| **T-16** | Elevation of Privilege | **Trust laundering through profile change** after a fingerprint profile upgrade | Trust records bind `profile_version`; mismatch → `CHANGED` → deny until re-enrolled | None within scope; forces explicit human re-approval |
| **T-17** | Repudiation | Denial or trust change happens without evidence | Every capability refusal, schema rejection, drift, enrollment-visible drift, and policy denial is audited with a stable reason code | Audit is local-only (see T-04) |

### Threat actors newly modelled

- **Malicious MCP server author** who publishes a plausible tool and changes metadata later (T-09).
- **Compromised dependency of a legitimate server** that changes behaviour without touching metadata (unmitigable in Mission 01; see limitations 8).
- **Insider with same-user file access** who edits trust records or configuration (T-13, Mission 02/05).

### Explicitly not mitigated in Mission 01

- A malicious upstream executing arbitrary side effects behind an approved tool (requires OS
  confinement, Mission 03).
- Prompt injection that convinces the *agent* to request an already-authorized tool for a harmful
  purpose; KERNVEIL limits *which* operations occur, not the agent's intent.
- Supply-chain artefacts inside the upstream server's own dependencies (Mission 02).
