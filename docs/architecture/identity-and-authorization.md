# KERNVEIL Identity and Authorization Architecture (Mission 04)

**Version:** `0.4.0-mission04`  
**Status:** Active (`ENFORCE` / `GATEWAY` / `CONFINED` verified; zero runtime ML/LLM/cloud dependencies)

## 1. Architectural Overview

KERNVEIL's Mission 04 authorization plane adds fail-closed cryptographic identity, single-use scoped capabilities, durable human-approval orchestration, monotonic clock-rollback detection, and revocation ledgers across all three execution surfaces:

1. **MCP Security Gateway** (`internal/gateway`) — `DomainMCP` (`"mcp_tool_call"`)
2. **Mediated Supply-Chain Installer** (`internal/installer`) — `DomainInstaller` (`"installer_apply"`)
3. **Confined Process Execution** (`internal/runtimeexec` & `internal/sandbox`) — `DomainConfinedExec` (`"confined_exec"`)

All three surfaces delegate credential verification, approval creation/consumption, and mandatory pre-dispatch audit logging to one shared orchestration service (`internal/authorization`).

## 2. Package Architecture

| Package | Responsibility | Persistence Format & Isolation |
|---|---|---|
| `internal/keyring` | Trusted Ed25519 issuer key generation (`Ed25519ctx`), external public-key registration, key rotation, revocation | `keyring.json` (public keys/status only) + `keys/<key_id>.key.json` (`0600` private seeds) |
| `internal/identity` | Versioned, domain-separated cryptographic `SessionIdentity` (`kvs-*`), monotonic clock floor | `sessions/records/<session_id>.json` (`0600`) + `clock-floor.json` |
| `internal/capabilitytoken` | Versioned, domain-separated, Ed25519ctx-signed scoped credentials (`kvc-*`) + salted canonical `ActionDigest` | Signed JSON tokens; never grants cross-domain/cross-session/mutated-argument replay |
| `internal/approval` | Bounded `PENDING` request queue, non-self-approval workflow, revocation ledger (`revocations.json`), OS-atomic single-use claim tombstones (`O_CREATE\|O_EXCL`) | `requests/<request_id>.json` (scrubbed `Args`), `claims/<capability_id>.claim`, `revocations.json`, `clock-floor.json` |
| `internal/authorization` | Unified `AuthorizeAction` pipeline (`VerifySession` -> `CreateRequest` or `ClaimSingleUse` -> mandatory `audit.Journal` commit -> `RecordOutcome`) | Coordinates stores fail-closed; aborts dispatch on audit write failure |
| `internal/policy` | Deterministic rule evaluation supporting `ALLOW`, `DENY`, and `REQUIRE_APPROVAL` (`ApprovalRequired` / `Approval*` reason codes) | Hard `DENY` strictly overrides `REQUIRE_APPROVAL` and `ALLOW`; `MONITOR` never creates enforced grants |
| `internal/audit` | Hash-chained JSONL Schema v3 (`key_id`, `capability_id`, `approval_id`, `action_digest`) with secret redaction | Backwards compatible verification for historical v1 & v2 journals |
| `internal/sandbox` | HostContext administrative isolation preventing `CONFINED` workloads from reading or writing identity, keyring, or approval directories | Enforced via Landlock + mount namespace + seccomp + non-root userns on Linux (`x86_64`) |

## 3. Precedence & Trust Boundaries

Evaluation order for any mediated operation in `ENFORCE` mode:

1. **Structural & Input Integrity:** Strict JSON decoding (unknown fields & duplicate keys denied), catalog/schema validation, install-plan strict verification, artifact digest verification, sandbox profile structural + HostContext validation.
2. **Session Verification:** If cryptographic sessions are enabled or `kvs-*` is active, verify Ed25519ctx signature, active state, expiration, monotonic clock floor, domain isolation, policy digest binding, and revocation ledger.
3. **Policy Evaluation (`DENY` Finality):** Hard `DENY` rules unconditionally terminate authorization before approvals or capabilities are consulted. Missing required tool trust or fingerprint mismatch similarly fails closed.
4. **Scoped Human Approval (`REQUIRE_APPROVAL`):**
   - No `approval_id` / `capability_token` supplied -> create bounded `PENDING` request, append `APPROVAL_REQUESTED` audit record, deny fail-closed (`APPROVAL_REQUIRED`).
   - `approval_id` or `capability_token` supplied -> verify request state, revocations ledger across `(approval, capability, session, key, fingerprint)`, Ed25519ctx signature against local `keyring`, exact `PolicyDigest`, exact `SessionID`, exact target bindings, and recomputed canonical `ActionDigest`, then atomically acquire `O_CREATE|O_EXCL` claim tombstone.
5. **Mandatory Pre-Dispatch Audit:** Append fsynced Schema v3 audit record (`CAPABILITY_CLAIMED`) **before** any upstream RPC, installer execution, or sandbox spawn. Any audit failure aborts dispatch and marks `OUTCOME_UNKNOWN`.
6. **Terminal Outcome Accounting:** Dispatch result records `COMPLETED`, `FAILED`, or `OUTCOME_UNKNOWN` (e.g. timeouts, upstream write errors). Single-use tombstones are **never** reopened for automatic retry.

## 4. Documented Trust Model & Honest Limits

- Capability credentials are **signed, narrowly scoped, short-lived, single-use bearer tokens** verified against locally trusted keys (`keyring.json`), **not** hardware-backed proof-of-possession tokens.
- Same-UID host compromise outside `CONFINED` sandboxes can access local `0600` files; Windows permission bits are non-authoritative compared to Linux UID/mode + `CONFINED` Landlock boundaries.
- Revocation and monotonic clock floors rely on local storage integrity (`approval` + `keyring` + `identity` directories).
