# Identity & Authorization Threat Model (Mission 04)

**Version:** `0.4.0-mission04`  
**Scope:** Local identity/keyring management, cryptographic session binding, scoped capability tokens, durable approval workflows, replay prevention, and revocation across MCP, installer, and confined runtime boundaries.

---

## 1. Security Principals & Trust Levels

| Principal | Trust Level | Authority / Boundary |
|---|---|---|
| Trusted Local Administrator | Trusted (root/admin of KERNVEIL host store) | Initializes/rotates/revokes keys; approves/denies/revokes `PENDING` requests via CLI outside confined boundary |
| Human Approver | Trusted via host administrative terminal | Inspects redacted approval details and approves exact `ActionDigest` |
| KERNVEIL Trusted Supervisor | Trusted host runtime | Computes canonical `ActionDigest`, enforces policy, claims tokens, commits audit records before dispatch |
| Session Identity | Correlated or locally signed context | Scopes operations to one session lifecycle (`CREATED`..`TERMINATED`); never sole authentication proof |
| MCP Client / AI Agent | Untrusted / partially constrained caller | Submits JSON-RPC requests; cannot enroll tools, mint keys, or approve its own `REQUIRE_APPROVAL` requests |
| Upstream MCP Server | Untrusted external process | Exposes tools/schemas; must remain isolated from `keyring`, `approval`, `audit`, and `state` directories |
| Confined Workload | Hostile within OS sandbox | Runs under namespaces + Landlock + seccomp; must fail `EACCES`/`ENOENT` if accessing approval/keyring files |
| Arbitrary Host Process (same UID) | Out of OS isolation scope | Shares OS user identity unless isolated; local file permissions (`0600`/`0700`) cannot stop same-UID host readers |

---

## 2. Protected Assets

1. **Ed25519 Private Signing Keys (`keys/*.key.json`):** Integrity & confidentiality critical; compromise permits forging capability tokens until key revocation.
2. **Public Keyring Manifest (`keyring.json`):** Integrity critical; tampering substitutes attacker keys as trusted issuers.
3. **Approval Requests & Decisions (`requests/*.json`):** Integrity & state-transition critical (`PENDING` -> `APPROVED` -> `CLAIMED` -> terminal).
4. **Single-Use Claim Tombstones (`claims/*.claim`):** Atomicity & durability critical; prevents concurrent replay/double dispatch.
5. **Revocation Ledger (`revocations.json`):** Integrity & availability critical; unavailability must fail closed.
6. **Session Identities, Policies, Tool Fingerprints, Install Plans, Sandbox Profiles, Audit Journal.**

---

## 3. Threat Scenarios & Mitigations

| ID | Threat | Attack Vector | Mitigation in Mission 04 | Linked Controls |
|---|---|---|---|---|
| **T-M04-01** | Token / Signature Forgery & Inline Key Injection | Attacker attaches self-signed public key or sets `alg: none` inside capability payload | Tokens never carry verification keys; fixed `Algorithm: "Ed25519ctx"`, lookup exclusively by `(Issuer, KeyID)` in local trusted `keyring.json` | `keyring.Verify`, `DecodeToken` |
| **T-M04-02** | Cross-Domain Capability Reuse | Valid `mcp_tool_call` capability replayed against `installer_apply`, `confined_exec`, or `admin_approval` | RFC 8032 `Ed25519ctx` context string embeds domain + `Token.Domain` checked explicitly | `VerifyToken`, `Domain` binding |
| **T-M04-03** | Cross-Session / Cross-Server / Cross-Tool Confusion | Token minted for server A / tool X / session S1 presented on server B / tool Y / session S2 | `VerifyToken` enforces exact `SessionID`, `Audience`, `ServerID`, `ToolName`, `ToolFingerprint`, `PolicyDigest` | `VerifyToken`, `ActionSpec` |
| **T-M04-04** | Confused Deputy Argument Mutation | Approval granted for safe read arg; attacker alters arg/plan/profile before dispatch | Supervisor computes canonical SHA-256 `ActionDigest` (`kernveil-action-v1\x00`) internally and rejects mismatch (`APPROVAL_SCOPE_MISMATCH`) | `ComputeActionDigest`, `ClaimSingleUse` |
| **T-M04-05** | Concurrent Single-Use Replay | Multiple goroutines or separate CLI/gateway processes race to consume same one-time grant | OS-atomic `O_CREATE\|O_EXCL` claim tombstone (`claims/<cap_id>.claim`) linearizes exactly 1 winner; losers get `APPROVAL_ALREADY_CONSUMED` | `ClaimSingleUse` concurrency & multi-proc tests |
| **T-M04-06** | Self-Approval by Confined Workload / Agent | Confined MCP server or agent invokes approval store or MCP tool to approve itself | Administrative approval exists only in host CLI outside MCP tool namespace; `HostContext` blocks `ApprovalDir` and `IdentityDir` inside sandbox | `HostContext`, `ValidateHostContext` |
| **T-M04-07** | Approval Bypass of Hard `DENY` / Trust / Confinement | Attacker obtains valid human approval hoping to override explicit `DENY`, untrusted tool, bad SHA, or unconfined fallback | `DENY` > trust/digest/confinement checks > `REQUIRE_APPROVAL` monotonicity enforced in policy, MCP gateway, installer, and `runtimeexec` | `policy.Evaluate`, `Mediator.Apply`, `Gateway` |
| **T-M04-08** | Clock Rollback Resurrecting Expired Grants | System wall clock set backward past capability/approval expiration | Persisted monotonic clock floor (`clock_floor.json`) rejects backward clock jumps (`ErrClockRollback`) and refuses extending expired lifetimes | `CheckClock`, `VerifyToken` |
| **T-M04-09** | Interrupted Dispatch Double Execution | Crash after claim but before recording `COMPLETED` retries same approval | Claimed tombstones remain locked (`OUTCOME_UNKNOWN` on recovery); automatic replay is forbidden; fresh approval required | `ClaimSingleUse`, `RecordOutcome` |
| **T-M04-10** | Corrupt Storage Fail-Open | Malformed JSON or truncated approval/revocation/keyring file bypassed cleanly | Strict JSON `DisallowUnknownFields` + fail-closed error propagation -> `APPROVAL_STORAGE_UNAVAILABLE` | Negative corruption tests |

---

## 4. Explicit Out-of-Scope & Unsolved Limits

- Host kernel or `root`/administrator compromise.
- Same-UID unrestricted local processes outside KERNVEIL sandbox stealing bearer token files or key files on Windows ACLs or shared user sessions.
- Cryptographic proof of physical human biometric presence (CLI approval proves administrative-channel command invocation, **not** physical hardware MFA or separate user session).
