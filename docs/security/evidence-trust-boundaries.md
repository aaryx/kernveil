# KERNVEIL Evidence & Recovery Trust Boundaries (Mission 05)

## 1. Local vs Independently Retained Trust Anchors
- **Local Hash Chain (`audit.jsonl`):** Proves internal byte-for-byte consistency from `GenesisPrevHash` (`0000...0000`) to `head_hash`. Detects uncoordinated mid-file corruption, single-record tampering, deletion, or reordering.
- **Local Checkpoints:** Convenient structural summaries stored in `.kernveil-audit/checkpoints/`. Co-located checkpoints share the host filesystem trust boundary with `audit.jsonl` and do **NOT** resist an attacker able to overwrite both.
- **Independently Retained Checkpoints:** Checkpoints exported (`kernveil audit checkpoint verify --trusted-checkpoint <external.json>`) to a separate host, offline media, CI artifact, or hardware medium bound KERNVEIL's audit history: truncation before or rewrite incompatible with an independently held checkpoint is **deterministically detected**.

## 2. Key-Purpose Domain Separation
- Capability / session keys (`PurposeCapability = "capability"`, or legacy unspecified default for M04 compatibility) sign runtime grants and session identities under `"kernveil-cap-v1:*"` and `"kernveil-session-v1"`.
- Audit checkpoint keys (`PurposeCheckpoint = "audit_checkpoint"`) sign checkpoints under `"kernveil-checkpoint-v1"` and evidence bundles under `"kernveil-evidence-v1"`.
- Cross-purpose usage is rejected fail-closed (`keyring.ErrKeyPurposeMismatch`): a capability-signing key cannot sign audit checkpoints or evidence manifests.

## 3. Evidence Bundle Completeness Labels
Every exported evidence bundle carries an explicit `CompletenessScope` label (`COMPLETE_JOURNAL`, `VERIFIED_PREFIX`, `SELECTED_EVENTS`, `PARTIAL_RECONSTRUCTION`):
- `COMPLETE_JOURNAL` / `VERIFIED_PREFIX` may prove unbroken chain integrity against genesis and any included trusted checkpoint.
- `SELECTED_EVENTS` / `PARTIAL_RECONSTRUCTION` document **only** the exported records and their embedded digest manifest; offline verification explicitly reports that filtered subsets do NOT prove total-journal completeness.

## 4. Recoverability Boundary & Irreversible Side Effects
Filesystem snapshots & recovery plans cover **explicitly enrolled workspace regular files and directories only**. They can **never** claim to reverse outbound HTTP/network calls, MCP external database mutations, exfiltrated secrets, published packages/emails, `git push`, or external API state (`docs/security/recovery-limitations.md`).
