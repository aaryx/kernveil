# KERNVEIL Non-Negotiable Security Invariants

Mission 00 invariants 1–10 are preserved unchanged. Mission 01 additions are 11–18.

1. **Zero Runtime AI/ML:** No machine learning, deep learning, LLM APIs, embeddings, vector databases, GPUs, or inference services at runtime.
2. **Deterministic Default-Deny:** Missing policy, unknown operations, unconfigured tools, or evaluation errors evaluate deterministically to `DENY`.
3. **Deny Precedence:** Whenever any matching `DENY` rule applies, the decision is `DENY` regardless of rule ordering or matching `ALLOW` rules.
4. **No Risk-Score Bypass:** Advisory signals (package age, metadata completeness, or future risk metrics) can never override a hard `DENY`.
5. **Fail-Closed Validation:** Invalid config, unknown security fields, duplicate JSON keys, oversized protocol frames, or unsupported operating modes fail closed — never falling back to permissive operation.
6. **Mandatory Pre-Dispatch Audit:** No authorized security-sensitive MCP tool invocation is dispatched upstream unless its pre-dispatch audit record is durably persisted first.
7. **Untrusted Metadata Isolation:** MCP tool descriptions, `annotations` (`readOnlyHint`, `destructiveHint`), and registry metadata never grant or expand authorization.
8. **Scoped Tool Identity:** Tools are identified by `(server_id, tool_name)`, not ambiguous global tool names; schema fingerprints do not prove server implementation integrity.
9. **Honest Boundary Distinction:**
   - `GATEWAY` mode mediates MCP requests passing through the proxy; it is NOT OS confinement (`CONFINED`).
   - Lexical path checks are NOT kernel-enforced isolation.
   - Package age is NOT proof of trustworthiness.
   - Local hash chains are tamper-evident relative to trusted state, NOT tamper-proof against truncation/rewrite.
   - No universal rollback is claimed.
10. **Strict Stream Separation:** In stdio MCP mode, `stdout` carries exclusively JSON-RPC 2.0 protocol lines; all diagnostics go to `stderr` or file sinks.

## Mission 01 invariants

11. **Discovery is not authority.** A catalog entry exists because an upstream advertised it. No catalog state — new, refreshed, complete, or unchanged — creates trust or authorization. Only explicit local enrollment creates `TRUSTED`, and only policy may grant a call.
12. **Fingerprint determinism.** Under a fixed profile version, the same definition produces the same SHA-256 across processes, restarts, and machines. Any material change to a bound field (server id, tool name, description, schemas, annotations, unknown members, presence flags) changes the digest. Non-material serialization differences (member order) do not.
13. **Trust is exact and server-scoped.** A `require_trust` rule authorizes only when the observed fingerprint **and** profile version equal the enrolled values for the same `server_id`+`tool_name`. `CHANGED`, `REVOKED`, `UNKNOWN`, and `UNAVAILABLE` all deny. Trust never transfers across servers, tools, or profile versions.
14. **Evidence before dispatch, always.** With `audit.mandatory: true`, a failed or unconfirmed durable append aborts the call with no upstream write. Audit failure is never downgraded to a diagnostic log.
15. **Capability default-deny.** Any method outside the enforced matrix fails (`-32601`) before upstream traffic. Upstream-advertised capabilities and client-requested capabilities never widen the matrix. Lifecycle messages needed for a valid session are handled without action authorization, and nothing else is.
16. **Argument validation precedes policy and dispatch.** With schema validation enabled, an argument set that violates the advertised schema is rejected with `-32602` and never reaches policy approval, audit-as-authorized, or the upstream process.
17. **Authorization is request-bound.** The authorization record binds session id, request id, server, tool, fingerprint, catalog generation, policy version, and decision reason. A decision cannot be replayed for a different request, tool, or generation; if trust or catalog state changes before dispatch, the call is denied rather than dispatched under stale authority.
18. **No silent trust mutation.** Enrolling over an existing trusted record with a different fingerprint requires explicit `--replace`; revocation is explicit; a corrupt or unreadable trust store denies all trust-dependent calls instead of behaving as an empty store.

Each invariant has a named negative test; see `docs/verification/mission-01-closure-report.md` §"Security invariant coverage".

## Mission 02 invariants

19. **Exact identity only.** No package, artifact, source or operation is authorized from a range,
    dist-tag, VCS reference, URL, or ambiguous name. Unsupported forms are classified and denied.
20. **Metadata is not trust.** Registry existence, age, popularity, an exposed attestation, or a
    cached record never authorizes by itself. Every mandatory check is evaluated from explicit
    evidence; absence is failure.
21. **Deny precedence survives allowlisting.** An allowlist entry can relax only the two age
    thresholds, and only when `allowlist_bypasses_age` is set. It never bypasses an explicit deny,
    digest requirement, provenance requirement, advisory limit, source restriction, graph bound, or
    script prohibition.
22. **Artifact bytes must match declared metadata.** A plan artifact is usable only when the digest
    KERNVEIL computed equals a digest declared for that exact package/version/filename. A single
    mismatch fails even if another algorithm matches.
23. **Unverifiable provenance fails closed.** The default provider is unsupported. A policy that
    requires provenance denies unless a configured trusted key signed a statement whose subject
    digest equals the verified artifact digest.
24. **Registry unavailability is not a decision.** Timeouts, 5xx, incomplete metadata, oversized
    responses, and corrupt cache records are classified failures; none becomes an allow.
25. **Plans are evidence, not bearer tokens.** A modified, expired, incomplete, wrong-policy, or
    changed-input plan cannot authorize dispatch. Integrity is recomputed; expiry is ≤24 h and is
    enforced at apply time against the current policy digest.
26. **Dispatch requires durable authorization evidence and explicit intent.** No child process is
    started without `--confirm`, the exact plan digest, a verified artifact store, matching input
    bytes, a configured journal, and successful pre-dispatch and dispatch appends.
27. **Denied installs invoke no installer.** Every denial path returns before executor invocation;
    this is tested for ten distinct failure classes and asserted by counting executor calls.
28. **Installation is not success.** `AUTHORIZED`, `DISPATCHED`, `SUCCEEDED`, `FAILED`, `UNKNOWN`
    and `POST_VERIFY_FAILED` are distinct; a successful exit does not set `Verified` without a
    post-verify hook.
29. **SBOM scope is labeled.** A CycloneDX document is exported only from a verified plan and is
    marked `RESOLVED_NOT_INSTALLED`; it never claims installed-state evidence.
30. **No universal enforcement claim.** The installer boundary is the exact mediated invocation,
    not OS confinement, terminal interception, or other package managers.

## Mission 04 invariants (identity, capability, human approval, replay & revocation)

31. **No ambient identity bypass.** Untrusted session identifiers or unauthenticated sessions fail closed whenever cryptographic session enforcement is active; `Ed25519ctx` verification binds exact session ID, issuer/key, authorization domain, execution mode, policy digest, and monotonic clock floor.
32. **Keyring trust sovereignty.** Credentials can never introduce embedded verification keys or trust anchors; verification resolves `(issuer, key_id)` exclusively from the locally trusted `keyring.json`, where `ROTATED` keys cannot verify new capabilities and `REVOKED` keys fail all operations immediately.
33. **Canonical domain & action isolation.** Capabilities bind `"kernveil-cap-v1:" + domain` via Ed25519ctx context separation and recompute the salted canonical SHA-256 `ActionDigest` inside the supervisor boundary (`subtle.ConstantTimeCompare`), blocking cross-domain, cross-session, cross-policy, and argument-tampered reuse before claim consumption.
34. **Non-self-approval & bounded queues.** An untrusted requestor (`principal`) cannot approve its own approval request (`ErrSelfApproval`), and active `PENDING` approval requests are bounded (`DefaultMaxPending = 256`) to mitigate queue flooding.
35. **OS-atomic single-use claim & non-replay.** Single-use capability consumption uses OS-atomic `O_CREATE|O_EXCL` tombstone creation (`claims/<capability_id>.claim`); uncertain execution results (`OUTCOME_UNKNOWN`), timeouts, or audit failures never restore a claimed capability for automatic replay.
36. **Policy `DENY` & technical integrity finality.** Hard `DENY` rules, missing tool trust, tampered artifact digests, expired plans, and `CONFINED` host-context violations strictly override `REQUIRE_APPROVAL` and cannot be bypassed by any approval or capability token. `CONFINED` processes are also barred by `HostContext` from reading or writing identity, keyring, or approval stores.

## Mission 05 & 06 invariants (durability, recovery, confinement closure & SSRF hardening)

37. **Stale catalog fail-closed.** Any upstream `notifications/tools/list_changed` event immediately marks the session catalog stale (`Snapshot.Stale = true`); `GATEWAY` / `CONFINED` tool execution fails closed (`CATALOG_STALE`) until `tools/list` publishes a fresh generation.
38. **Dial-time SSRF & DNS-rebinding defense.** All production outbound registry, artifact, and OSV clients bind to resolved socket checks (`netguard.SafeDialContext`) blocking loopback, RFC1918, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, and cross-origin HTTP redirects.
39. **Fail-closed cgroup v2 & inherited-FD teardown.** Required cgroup v2 budgets verify controller writes and clean up atomically via `cgroup.kill`; host FDs `>= 6` are flagged `FD_CLOEXEC` prior to `syscall.Exec` so zero host handles survive exec into confined workloads.
40. **Unrooted bundle fail-closed provenance.** Wrapped PEP 740 / Sigstore bundles lacking trusted verification material fail closed (`StatusUnsupported`) while still detecting subject digest mismatches.
41. **Deterministic non-bypass typosquat scoring.** Zero-ML/LLM typosquatting signals (`internal/typosquat`) operate deterministically and can elevate `DenyHighTyposquat` denials without ever weakening or overriding hard `DENY` rules.

