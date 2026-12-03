# KERNVEIL Audit Checkpoint & Offline Evidence Contract

**Scope:** `internal/checkpoint`, `internal/incident`, `internal/evidence`  
**Status:** Active in Mission 05 (`0.5.0-mission05`)

---

## 1. Signed Audit Checkpoint Format (`kernveil-checkpoint-v1`)

Checkpoints bind an audit journal's `ledger_id`, `sequence`, and `head_hash` at a point in time using an Ed25519ctx key whose `purpose` is strictly `audit_checkpoint`.

### Canonical Signed Payload

Signed with RFC 8032 `Ed25519ctx` (`context = "kernveil-checkpoint-v1"`) over deterministic canonical JSON (`identity.MarshalCanonical`):

- `schema_version` (`1`)
- `checkpoint_id` (`kvchk-...`)
- `ledger_id`
- `sequence` (verified `HeadSequence`)
- `record_count` (verified `RecordCount`)
- `head_hash` (64-hex SHA-256 `RecordHash` at `sequence`)
- `journal_basename`
- `issuer`
- `key_id`
- `algorithm` (`Ed25519ctx`)
- `created_at_utc`

### Verification Rules

1. Key lookup is performed via `keyring.Store.VerifyWithPurpose(..., keyring.PurposeCheckpoint, ...)`. Keys minted for `capability`, `evidence`, or un-purposed general use fail closed with `keyring.ErrKeyPurposeMismatch`.
2. `VerifyJournalHistory(journalPath, cp, kr, allowRotated)` fails closed if:
   - The checkpoint signature is invalid or key is `REVOKED` (or `ROTATED` when `allowRotated=false`).
   - `journalPath` fails hash-chain validation from genesis (`audit.VerifyFile`).
   - `cp.LedgerID` disagrees with recorded `ledger_id` values in the journal (detects log replacement).
   - `journal.HeadSequence < cp.Sequence` (detects trailing truncation).
   - Record at `sequence == cp.Sequence` does not have `RecordHash == cp.HeadHash` (detects rewrite/forking).

---

## 2. Trust Boundary & Custody Limitations

- **Locally co-located checkpoints:** A checkpoint stored in the same filesystem/host writable by a local administrator does **not** defeat a local root/admin who alters both the journal and replaces the checkpoint keypair.
- **External custody assumption:** To detect arbitrary truncation or genesis rewrite, checkpoint JSON files (or copies of `head_hash`/`sequence` anchored externally) must be copied to an independent read-only store, WORM target, or remote verifier keyring whose private keys are not writable by the supervised workload.
- **Post-checkpoint window:** Events appended after the latest externally retained checkpoint rely solely on the local hash chain until the next external checkpoint is committed.

---

## 3. Evidence Bundle Completeness Scopes

Every offline evidence bundle (`internal/evidence`) carries one explicit completeness classification signed inside `manifest.json` (`context = "kernveil-evidence-v1"`, key purpose `evidence`):

| Scope | Meaning |
| :--- | :--- |
| `COMPLETE_JOURNAL` | Bundle includes the full verified active journal from sequence 1 through EOF (and optional linked checkpoint). |
| `VERIFIED_PREFIX` | Bundle covers a cryptographically verified contiguous prefix anchored by a signed checkpoint; records after that prefix may be absent. |
| `SELECTED_EVENTS` | Filtered forensic excerpt for specific session/request/recovery IDs; NOT a full journal proof. |
| `PARTIAL_RECONSTRUCTION` | One or more expected artifacts (sessions, approvals, snapshots, or checkpoints) were missing or corrupt; see `unknown_gaps`. |

Offline verification (`VerifyBundleOffline`) verifies the Ed25519ctx manifest signature against an explicit caller-supplied trusted `keyring.Store` (never blindly trusting an unverified key carried inside the bundle), validates every relative path inside `os.Root` (`openat2`/handle containment, no symlinks or `..`), and recomputes SHA-256 digests and exact byte sizes of every listed bundle file.
