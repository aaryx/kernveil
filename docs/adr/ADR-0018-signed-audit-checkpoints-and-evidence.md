# ADR-0018: Signed Audit Checkpoints, Key-Purpose Separation & Evidence Bundles

- **Status:** Accepted (`0.5.0-mission05`)
- **Context:** Local SHA-256 hash chains in `audit.jsonl` cannot detect tail truncation or complete genesis rewrites when both `audit.jsonl` and local metadata live on one writable filesystem, and Mission 04 Ed25519 keys served capability/session issuance.
- **Decision:**
  1. Preserve verification of existing Schema `v1`, `v2`, and `v3` audit records untouched; add additive Schema `v4` (`ledger_id`, `snapshot_id`, `recovery_plan_id`, optional incident correlation fields) and an exclusive non-blocking OS writer lock (`flock`/`LockFileEx`) to prevent multi-process log interleaving.
  2. Extend `keyring.PublicKeyRecord` with explicit `purpose` (`"capability"` vs `"audit_checkpoint"` vs `"evidence"`), requiring checkpoint verifiers to reject keys lacking `"audit_checkpoint"` purpose AND using Ed25519ctx context `"kernveil-checkpoint-v1"`.
  3. Implement signed hash-chain checkpoints (`internal/checkpoint`) rather than distributed consensus or Merkle CT trees, pairing simple $O(1)$ signing + linear prefix/divergence checks against externally retained trusted checkpoints.
  4. Build deterministic incident reconstruction & verifiable offline evidence bundles (`internal/incident`, `internal/evidence`) with explicit completeness labeling (`COMPLETE_JOURNAL` vs `SELECTED_EVENTS`).
- **Consequences:** Offline independent audit verification detects truncation and divergent history relative to any externally retained trusted checkpoint without network/CGO dependencies.
