---
name: kernveil-durable-storage
description: "Design and review durable local storage and SQLite transactions for KERNVEIL: WAL vs DELETE modes, PRAGMA synchronous/busy_timeout/foreign_keys, atomic file commits, crash recovery, disk-full handling, and WSL2 DrvFs caveats."
metadata:
  version: "1.0.0"
  domains: "H G D"
---

# kernveil-durable-storage

## Purpose and Scope

Provide concrete engineering guidance for durable local persistence (SQLite transactions, append-only journals, and atomic filesystem state transitions) without prematurely choosing a Go SQLite driver (`modernc.org/sqlite` vs `mattn/go-sqlite3` vs custom append-only store) before Mission 00.

## Activation Triggers

Use when:
- Designing or reviewing SQLite schemas, PRAGMAs, transaction isolation, connection pooling, or migrations.
- Implementing atomic file writes, recovery journals, preimage metadata stores, or crash-safe audit/state persistence.
- Evaluating filesystem durability assumptions on native Linux filesystems vs WSL2 DrvFs (`/mnt/c`).

Do not use for:
- Cryptographic hash-chain structure, canonical serialization, or signing key custody (use `kernveil-audit-integrity`).
- Enrolled-root restoration conflict policy (use `kernveil-rollback-safety`).

## Engineering Guidance

### 1. SQLite Durability and Concurrency Mechanics (When SQLite Is Selected)
- **Journal mode tradeoffs:**
  - `WAL` (Write-Ahead Logging): improves concurrent reader/writer throughput and reduces write amplification, BUT requires shared-memory (`-shm`) and WAL (`-wal`) sidecar files, does **not** work reliably across network filesystems or some Plan9/9P mounts (e.g., WSL2 `/mnt/c` DrvFs), and needs bounded checkpointing (`PRAGMA wal_autocheckpoint` + explicit checkpoint on clean shutdown) so the `-wal` file does not grow unboundedly.
  - `DELETE` (rollback journal): simpler single-file semantics after commit, safer on restrictive/non-local mounts, at the cost of writer blocking readers.
  - Measure and verify against the supported target filesystems in Mission 00 rather than assuming `WAL` works everywhere.
- **Durability PRAGMAs:**
  - `PRAGMA synchronous = FULL` (or `EXTRA` where paranoid rollback safety is required): required when durability across OS crash/power loss is claimed; `NORMAL` in WAL mode can lose recently committed transactions on OS crash (though database consistency is preserved). Document the exact guarantee honestly!
  - `PRAGMA foreign_keys = ON`: **must be set per connection** (SQLite defaults it OFF per connection!).
  - `PRAGMA busy_timeout = <bounded_ms>`: prevents immediate `SQLITE_BUSY` failures under transient contention, paired with bounded retry/failure semantics.
  - `PRAGMA secure_delete = ON` (evaluate tradeoff when sensitive metadata must not linger in freelist pages).
- **Transaction & connection pool discipline in Go `database/sql`:**
  - Use **`BEGIN IMMEDIATE`** for write transactions (rather than deferred `BEGIN`) to avoid mid-transaction reader-to-writer upgrade deadlocks (`SQLITE_BUSY` returned immediately even with `busy_timeout`).
  - For write connections, enforce a **single-writer serialized pool** (`SetMaxOpenConns(1)` for the writer handle, optionally separate read-only pool in WAL mode) and verify PRAGMAs apply via connection init hooks so newly opened pooled connections never lose `foreign_keys` or `busy_timeout`.
  - Never silently ignore `tx.Rollback()` / `rows.Err()` / `rows.Close()` / `stmt.Close()` errors on write paths.

### 2. Atomic File Persistence (Non-SQLite Files, Configs, Preimages, Checkpoints)
- **Correct atomic replacement sequence on POSIX:**
  1. Create temporary file in the **same directory** (same filesystem mount — prevents `EXDEV` cross-device rename failure!) using restrictive mode (`0600`) and unpredictable unique name (`O_CREATE|O_EXCL`).
  2. Write complete bytes and verify short-write absence (`n == len(data)`).
  3. Call `f.Sync()` (`fsync`) and **check its error** before closing.
  4. Call `f.Close()` and **check its error** (NFS/buffered write errors can surface on `Close`!).
  5. Atomically rename temp file over destination (`os.Rename` or `renameat` relative to retained dirfd).
  6. Open and `fsync` the **parent directory** so the directory entry update is durable across crashes.
  7. On any failure before rename, remove the temp file cleanly and return an error (fail closed).

### 3. Crash Consistency, Schema Migrations, and Disk-Full (`ENOSPC`)
- **Durability ordering relative to protected effects:** for mandatory audit or rollback preimage capture, durable commit MUST succeed **before** authorizing/executing the protected external effect. If persistence fails (disk full, I/O error, lock timeout, corrupt DB), fail closed and deny the action.
- **Idempotent crash recovery:** on startup, verify database integrity (`PRAGMA quick_check` / `integrity_check` per startup budget), reconcile incomplete journaled states explicitly (mark unknown/incomplete rather than deleting evidence), and clean up orphaned temp files safely inside enrolled storage directories.
- **Transactional migrations:** version schemas explicitly (`PRAGMA user_version` or migration table), run DDL + version bump atomically where supported, reject downgrade or unrecognized future schema versions fail-closed.
- **Disk-full & quota resilience:** test `ENOSPC` during write, commit, WAL checkpoint, and backup staging; verify existing committed data remains readable and uncorrupted, and new protected actions fail closed cleanly.

### 4. Platform and Filesystem Reality (Linux vs WSL2)
- Native Linux ext4/xfs/btrfs inside WSL2 VHDX (`/home/...`) supports POSIX locking, atomic rename, and `fsync` semantics very differently from WSL2 Windows-mounted DrvFs (`/mnt/c/...`, 9P protocol).
- Even on native Linux, `fsync()` durability depends on storage write-barrier/disk cache behavior — never claim absolute power-loss immunity without stating OS/storage assumptions.

## Security Invariants

- Mandatory persistence failures (audit commit, preimage capture, state lock) always fail closed — never degrade silently to in-memory-only or dropped writes.
- Database and storage directories enforce restrictive permissions (`0700` dir, `0600` files) and reject symlink/reparse-point traversal.
- SQL queries must exclusively use parameterized placeholders (`?`) — zero string concatenation with untrusted inputs.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Assuming `PRAGMA foreign_keys = ON` persists across `sql.DB` pooled connections | Each new SQLite connection resets per-connection PRAGMAs to defaults | Apply PRAGMAs in connector/DSN init hook on every new connection |
| Using deferred `BEGIN` for read-then-write transactions in SQLite | Upgrade to write lock fails immediately with `SQLITE_BUSY`, ignoring `busy_timeout` | Use `BEGIN IMMEDIATE` and serialize writers |
| Using `WAL` mode on WSL2 `/mnt/c` DrvFs or network shares | Shared-memory locking fails or corrupts DB | Enforce local native filesystem or fall back to verified mode; fail closed if unsupported |
| Calling `os.WriteFile` for critical state/metadata | Truncates in place; crash mid-write leaves 0-byte or half-written corrupted file | Write temp file in same dir, `fsync` file, `Close`, atomic `Rename`, `fsync` parent dir |
| Ignoring `f.Close()` error after writing | Buffered flush errors are silently lost | Check both `f.Sync()` and `f.Close()` errors on every write handle |
| Skipping `rows.Err()` after `for rows.Next()` | Mid-iteration I/O or corruption errors look like normal empty EOF | Always inspect `rows.Err()` after row loops |

## Required Verification Procedures

1. Concurrent reader/writer stress tests under `-race` confirming zero `SQLITE_BUSY` failures within documented load bounds and intact foreign keys.
2. Fault-injection tests simulating `ENOSPC` (disk full), short writes, read-only filesystem, and killed writer mid-transaction, verifying zero corruption and fail-closed behavior.
3. Crash-point tests for atomic file replacement (failure before sync, before rename, after rename) verifying previous state or complete new state, never torn bytes.
4. Real-filesystem verification on each supported platform (native Linux ext4/tmpfs and WSL2 VHDX vs DrvFs error handling).

## Explicit Limitations

- Does not select SQLite vs pure-Go append-only storage or pick CGO vs pure-Go SQLite drivers; those are Mission 00 ADRs.
- User-space `fsync` cannot guarantee durability if the underlying hardware or hypervisor ignores flush barriers; document hardware/FS assumptions explicitly.

## Authoritative References

- [SQLite Atomic Commit](https://sqlite.org/atomiccommit.html)
- [SQLite Write-Ahead Logging](https://sqlite.org/wal.html)
- [SQLite PRAGMA Statements](https://sqlite.org/pragma.html)
- [pkg.go.dev/database/sql](https://pkg.go.dev/database/sql)

## Acceptance Criteria

- Every storage component documents its durability guarantee, journal/sync configuration, filesystem prerequisites, and crash-recovery state machine.
- Mandatory write failures fail closed before protected effects execute.
- Automated fault-injection and concurrency tests pass with fresh evidence on target filesystems.
