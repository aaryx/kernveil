# Mission 05 Technical Research: Tamper-Evident Audit Checkpoints, Incident Reconstruction, Safe Snapshotting & Crash-Consistent Recovery

**Scope:** Architecture evaluation & standards alignment for KERNVEIL `0.5.0-mission05` (pure Go stdlib, local-first, zero runtime ML/LLM/cloud dependencies).

---

## 1. Cryptographic Logs, Checkpoints & Tamper Evidence

- **RFC 8032 (`Ed25519ctx`) & RFC 8785 (JCS):** KERNVEIL already implements deterministic `Ed25519ctx` signatures via stdlib `crypto/ed25519` and deterministic canonical JSON (`identity.MarshalCanonical`). Reusing RFC 8032 context strings (`"kernveil-checkpoint-v1"`, `"kernveil-evidence-v1"`) prevents cross-domain signature confusion against MCP/capability tokens (`"kernveil-cap-v1:*"`) and sessions (`"kernveil-session-v1"`).
- **RFC 5848 (*Signed Syslog Messages*) & RFC 9162 (*Certificate Transparency v2*):**
  - *Takeaway for KERNVEIL:* RFC 5848 uses hash-chained blocks + public-key signatures over sequential log segments; RFC 9162 uses Merkle tree consistency & inclusion proofs for huge multi-tenant public logs.
  - *Architecture Decision:* Local single-host agent audit logs (1k–100k events) do **not** require distributed consensus (Trillian/immudb/Rekor), and signed hash-chain checkpoints `(ledger_id, schema_version, checkpoint_seq, head_seq, record_count, head_hash, prev_checkpoint_hash, key_id, context, created_at_utc, signature_b64)` give $O(1)$ signing + linear verifiable history pinning against an **independently retained external checkpoint copy** without Merkle bloat.
  - *Honest Boundary:* Storing checkpoints beside `audit.jsonl` detects uncoordinated modification relative to genesis or an earlier exported copy, NOT simultaneous rewrite/truncation by a privileged local administrator controlling both the journal and checkpoint directory.
- **Separate Checkpoint Signer Key Purpose:** Checkpoint verification keys must be bound explicitly to `purpose = "audit_checkpoint"` (or explicit checkpoint issuer trust policy) so a capability-issuing key cannot automatically sign/forge checkpoints unless explicitly authorized.

## 2. Digital Forensics & Incident Response (NIST SP 800-92, SP 800-61r3, OCSF, OTel, ATT&CK)

- **NIST SP 800-92 & SP 800-61 Rev. 3:** Require preserving original evidence chronologically, separating observed facts from analytical conclusions, documenting log retention & rotation boundaries, and handling unknown/incomplete execution outcomes explicitly rather than guessing success.
- **OCSF / OTel / MITRE ATT&CK Alignment:** Rather than pulling external SDKs or telemetry agents, KERNVEIL adopts structured correlation identifiers (`ledger_id`, `sequence`, `event_id`, `session_id`, `request_id`, `approval_id`, `capability_id`, `plan_id`, `snapshot_id`, `recovery_plan_id`, `policy_digest`, `profile_digest`) and deterministic classification rules (`UNAUTHORIZED_DENIED`, `TOOL_INTEGRITY_CHANGE`, `CAPABILITY_REPLAY_REJECTED`, `REVOKED_AUTHORIZATION`, `INVALID_ARTIFACT`, `CONFINEMENT_FAILURE`, `MANDATORY_AUDIT_FAILURE`, `FILESYSTEM_DIVERGENCE`, `OUTCOME_UNKNOWN`). *(No formal OCSF/RFC 9162 certification is claimed.)*

## 3. Traversal-Resistant Filesystem Safety & Crash Durability

- **Go 1.24+ `os.Root` (`openat` / `openat2` on Linux, handle containment on Windows):** Reading/writing workspace snapshots and applying file restorations through `os.OpenRoot(workspaceAbs)` rejects `../` escapes, absolute paths, and symlink targets pointing outside the enrolled root at the syscall/handle boundary cleanly without string-prefix TOCTOU races (`eval` -> `open` gaps).
- **`fsync(file)` vs `fsync(parentDir)` & Windows Semantics:** Per Linux `fsync(2)` / `rename(2)` & SQLite Atomic Commit analysis: calling `f.Sync()` makes **file data & inode** durable, NOT the directory entry or atomic rename itself — POSIX requires `dirFD.Sync()` after `os.Rename` / `O_CREATE|O_EXCL` creation! On Windows NTFS, directory handles do not support POSIX `FlushFileBuffers` via `os.File.Sync()` cleanly, and concurrent `Delete` + `Create` on lockfiles can surface transient `ERROR_ACCESS_DENIED` during `DELETE_PENDING` — both must be documented as explicit OS durability differences rather than falsely claiming identical hardware power-loss proofs.

## 4. Snapshot Architecture Selection (`restic` / `kopia` / `overlayfs` / `git-diff`)

| Option | Pros | Cons / Risks | Decision |
|---|---|---|---|
| **Option A: Bounded Content-Addressed Store (`SHA-256` blobs + JSON manifest via `os.Root`)** | Pure Go stdlib, deterministic SHA-256 verification, cross-platform Windows + Linux, deduplicates within tenant store, clean conflict comparison (preimage vs live vs postimage) | Point-in-time capture requires quiescence or concurrent-modification detection (`stat` + digest double-check) rather than filesystem-atomic CoW freeze | **SELECTED** |
| Option B: Raw full-tree copy per session | Simple | Unbounded disk bloat across repeated runs; slow; lacks hash identity | Rejected |
| Option C: Git worktree / `git diff` | Familiar | Fails in non-git dirs; mutates `.git` index; vulnerable to repo-local hooks/symlinks | Rejected |
| Option D: `overlayfs` / `fuse-overlayfs` / LVM | CoW speed | Linux-root/userns mount prerequisites break portable CLI, Windows & unprivileged test parity | Deferred |

## 5. Scanner Tooling Compatibility Assessment

- **`govulncheck` (`v1.10.0` via `go run` / CI):** Verified compatible with Go `1.27.4` (`No vulnerabilities found`).
- **`securego/gosec` (`v2.29.x`+) & `gitleaks` (`v8.30.x`+):** Both support Go 1.27 cleanly via official pinned GitHub releases or CI workflows without polluting `go.mod` runtime dependencies; evaluated as optional dev-only scanners in M05-033 (`verify.ps1` / CI or local check).
