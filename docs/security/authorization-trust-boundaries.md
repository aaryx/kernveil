# Authorization Trust Boundaries (Mission 04)

## Boundary Map

1. **Untrusted MCP Client / Agent <-> KERNVEIL Gateway (`gateway`):**
   - Untrusted inputs: tool names, JSON-RPC arguments, metadata, requested approval IDs.
   - Untrusted inputs NEVER decide policy, digest calculation, trust state, or signature trust anchors.
2. **KERNVEIL Gateway / CLI / Installer <-> Unified Authorization Service (`authorization`):**
   - Supervisor constructs canonical `ActionSpec` from verified catalog fingerprint, parsed JSON args, verified install plan, and validated sandbox profile.
   - Authorization evaluates policy (`DENY` > verification prerequisites > `REQUIRE_APPROVAL` > `ALLOW`), verifies cryptographic signatures against `keyring.Store`, acquires atomic `claims/<id>.claim`, commits `audit.Journal` before dispatch, and tracks outcome.
3. **Host Administrative CLI (`kernveil identity`, `kernveil approval`, `kernveil capability`) <-> Durable State (`keyring`, `approval`, `audit`, `sandbox sessions`):**
   - Outside any confined workload's filesystem/network/process boundary (`HostContext` marks `IdentityDir`, `ApprovalDir`, `AuditDir`, `StateDir`, `PolicyDirs`, `TrustDirs` write- AND read-protected from confined sandboxes).
4. **Same-User Host Reality (Honest Distinction):**
   - Under `CONFINED` Linux sandboxing, namespaces + Landlock + seccomp prevent confined child processes from reading `.kernveil-identity/` or `.kernveil-approvals/`.
   - Processes running *outside* `CONFINED` mode under the same OS user account are NOT kernel-isolated from those files; Windows permission bits alone do not match multi-user POSIX `0600` guarantees.
