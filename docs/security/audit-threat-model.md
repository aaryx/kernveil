# KERNVEIL Audit Threat Model (Mission 05)

## 1. Principals & Trust Roles
- **Trusted Supervisor (`kernveil`):** Orchestrates policy, capabilities, approvals, audit appending, and checkpoint signing when run as an uncompromised host user process.
- **Trusted Audit Writer:** Exclusive active writer holding `<auditPath>.lock` on an audit stream (`audit.Journal`).
- **Trusted Checkpoint Signer:** Holder of an Ed25519 signing key explicitly marked `purpose = "audit_checkpoint"` (distinct from capability/session keys).
- **Independent Checkpoint Verifier:** External operator or remote verifier validating `audit.jsonl` + retained trusted checkpoints offline (`audit verify --checkpoint ...` / `evidence verify`).
- **Unrestricted Same-User Host Adversary / Malicious Admin:** Adversary with disk write permissions on the local audit directory.

## 2. Protected Assets
1. Append-only audit journal segments & active `audit.jsonl` (`RecordSchemaVersion` 1..4).
2. `checkpoints/` signed checkpoint records + exported external checkpoint files.
3. Incident reconstructions & exported verifiable evidence bundles.
4. Checkpoint private signing key material (`keys/<key_id>.key.json`).

## 3. STRIDE Threat Matrix

| Threat Scenario | Adversary Capability | Attack Mechanism | KERNVEIL Control | Residual Risk / Honest Limit |
|---|---|---|---|---|
| **Record Modification / Insertion / Deletion / Reordering** | Disk write on `audit.jsonl` without valid key/rewrite | Alter payload, swap sequence, drop middle record | Domain-separated SHA-256 hash chain + canonical JSON + sequence monotonicity (`ValidateRecord`) | Recomputing from genesis defeats local-only hashes |
| **Journal Tail Truncation** | Delete last $k$ lines of `audit.jsonl` | Truncate recent denied/malicious events | Verify against independently retained trusted checkpoint (`sequence`, `head_hash`) (`M05-008`) | Undetectable *without* an external checkpoint stored outside local attacker reach |
| **Whole-History Replacement** | Rewrite entire `audit.jsonl` from sequence 1 | Generate self-consistent fake log | Anchor verification against externally retained checkpoint digest/signature + key pinning | Compromising BOTH local disk AND externally retained checkpoint/key defeats detection |
| **Stale Checkpoint Rollback** | Restore older signed checkpoint file | Rewind apparent log state | Monotonic `checkpoint_seq` / `head_sequence` checks + external anchor comparison | Local-only rollback without external anchor cannot prove latest checkpoint version |
| **Capability Key Confusion** | Sign checkpoint with MCP/approval issuer key | Forge audit checkpoint using compromised non-audit key | Explicit key purpose isolation (`PurposeCheckpoint` vs `PurposeCapability`, `"kernveil-checkpoint-v1"` Ed25519ctx context) | Shared filesystem access still puts local seeds under host-user risk |
| **Concurrent Multi-Writer Corruption** | Spawn two `kernveil` processes writing same `audit.jsonl` | Interleaved writes / duplicate sequence numbers | Exclusive OS advisory writer lock (`flock`/`LockFileEx` on `<path>.lock`) failing closed (`ErrJournalLocked`) | Advisory locks require cooperative KERNVEIL writers |
| **Secret Leakage in Logs** | Pass tokens/seeds/args in `Metadata` or error strings | Leak credentials in hash-chained audit records | Pre-hash redaction (`redactMetadata`), argument digest salting, and omitted raw blobs | Unlabeled free-form secrets outside redaction patterns must be minimized at call sites |
