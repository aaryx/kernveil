# Scoped Capability Authorization Contract (Mission 04)

## 1. Credential Model
Capability credentials (`capabilitytoken.Token`, `kvc-*`) are **short-lived, single-use (or tightly bounded), signed bearer tokens**, NOT cryptographic proof-of-possession (PoP) tokens (`bearer_model = "SIGNED_BEARER_CREDENTIAL_NOT_POP"`). Possession within the same OS trust boundary allows presentation until claimed, expired, or revoked.

## 2. Cryptographic & Domain Binding
- **Context String (`Ed25519ctx`):** `"kernveil-cap-v1:" + domain`. Cross-domain signature replay fails signature context verification even before outer claim checks.
- **Canonical `ActionDigest` (`ComputeActionDigest`):**
  `sha256("kernveil-action-v1\x00" || domain || "\x00" || canonicalJSON(domain_payload))`
  - **MCP (`mcp_tool_call`):** `session_id`, `policy_digest`, `server_id`, `tool_name`, `tool_fingerprint`, `catalog_generation`, `action_salt` (128-bit random salt), `arguments_digest` (`sha256("kernveil-args-v1\x00" || action_salt || "\x00" || canonical(args))`).
  - **Installer (`installer_apply`):** `session_id`, `policy_digest`, `ecosystem`, `plan_id`, `plan_digest`, `input_digest`, `target_dir`, `artifacts_digest`, `sandbox_profile_digest`.
  - **ConfinedExec (`confined_exec`):** `session_id`, `policy_digest`, `executable`, `exec_args`, `working_dir`, `env_digest`, `sandbox_profile_digest`.
  - **AdminApproval (`admin_approval`):** `session_id`, `policy_digest`, `approval_id`, `target_action_digest`.

## 3. Verification Rules (`capabilitytoken.VerifyToken`)
- Caller supplies a supervisor-constructed `VerifyExpectation` containing the currently observed target, `SessionID`, `Domain`, `PolicyDigest`, and full runtime `ActionSpec`.
- Tokens CANNOT introduce embedded verification keys (`keyring` resolves `(issuer, key_id)` strictly from trusted local manifest).
- Recomputes `ActionDigest` inside the authorization boundary and compares via `subtle.ConstantTimeCompare`.
- Maximum allowed lifetime: `MaxCapabilityTTL = 24h` (`NotBeforeUTC <= now < ExpiresAtUTC`).
