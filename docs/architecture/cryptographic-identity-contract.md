# Cryptographic Identity Contract (Mission 04)

## 1. Key Identifiers and Primitives
- **Algorithm:** Ed25519 with explicit RFC 8032 context separation (`Ed25519ctx` via Go stdlib `crypto/ed25519` options with `Hash: crypto.Hash(0)` and domain context).
- **Key ID Derivation (`keyring.ComputeKeyID`):** `kvk-` + first 16 hex chars of `sha256("kernveil-ed25519-pub-v1\x00" || pubKeyBytes)`.
- **Public vs Private Separation:**
  - `keyring.json`: Contains public metadata ONLY (`key_id`, `issuer`, `algorithm`, `public_key_b64`, `status`, `has_private_key`, timestamps, revocation reason). Private seeds are NEVER stored in `keyring.json` or CLI inspection outputs.
  - `keys/<key_id>.key.json` (`0600` inside `0700` dir): Stores Ed25519 32-byte private seed for local signing keys.

## 2. Session Identity (`identity.SessionIdentity`)
- **ID Format (`kvs-*`):** 128-bit CSPRNG (`crypto/rand`) hex identifier prefixed `kvs-`.
- **Signature Context:** `kernveil-session-v1`.
- **Canonical Signed Payload:** Schema version, `session_id`, `principal`, `issuer`, `key_id`, `mode`, `domain`, `policy_digest`, `sandbox_profile_digest`, `created_at_utc`, `expires_at_utc`.
- **Isolated Authorization Domains (`ValidDomain`):**
  1. `"mcp_tool_call"` (`DomainMCP`)
  2. `"installer_apply"` (`DomainInstaller`)
  3. `"confined_exec"` (`DomainConfinedExec`)
  4. `"admin_approval"` (`DomainAdminApproval`)
- **Fail-Closed Verification (`SessionStore.Verify`):** Rejects unknown keys/issuers, revoked/rotated keys, wrong domain, changed `policy_digest`, expired sessions, wall clock rollback (>5s past persistent `clock-floor.json`), corrupt/duplicate JSON, or missing Ed25519ctx signature when `requireAuthenticated=true`.
