# Approval Security Contract (Mission 04)

**Status:** Normative Contract (`0.4.0-mission04`)

1. **Exact Action Binding:** Every approval request (`kva-...`) and issued capability (`kvc-...`) binds a supervisor-computed SHA-256 `ActionDigest` (`kernveil-action-v1\x00`), `Domain`, `SessionID`, and `PolicyDigest`. Generic "yes/no" prompts without exact action binding are prohibited.
2. **Monotonic Precedence:** Human approval NEVER overrides:
   - explicit policy `DENY`,
   - missing or `CHANGED`/`REVOKED`/`UNAVAILABLE` tool trust,
   - schema validation failure,
   - invalid package/artifact digest or missing mandatory provenance,
   - failed `CONFINED` sandbox profile or kernel capability refusal (zero downgrade).
3. **Non-Self-Approval:** Confined workloads may neither invoke administrative approval CLI stores (blocked by Landlock + `HostContext`) nor approve requests via MCP tool calls.
4. **Non-Interactive Refusal:** In non-interactive contexts or runtime gateways without an already-approved non-expired/non-revoked `ApprovalID`/`Capability`, `REQUIRE_APPROVAL` deterministically creates/references at most a bounded `PENDING` request and denies dispatch (`APPROVAL_REQUIRED` / `APPROVAL_PENDING`).
5. **Single-Use Atomic Consumption & Unknown Outcomes:** Single-use grants linearize on `O_CREATE|O_EXCL` claim creation. Crashed or interrupted dispatches leave status `CLAIMED` / `OUTCOME_UNKNOWN` and NEVER revert to `APPROVED` for automatic replay.
6. **Honest Human Presence Caveat:** `kernveil approval approve` proves authorization via the host CLI channel under the invoking administrator's OS account; without an external hardware token or OS authentication prompt, it does not independently prove biometric human presence against compromised same-user local malware outside `CONFINED` isolation.
