---
name: kernveil-rollback-safety
description: "Design and review bounded filesystem recovery for KERNVEIL: enrolled roots, preimage/postimage verification, symlink/hardlink/rename safety, concurrent-change conflict detection, and explicit irreversibility limits."
metadata:
  version: "1.1.0"
  domains: "D G H"
---

# kernveil-rollback-safety

## Purpose and Scope

Provide engineering guidance for deterministic, bounded filesystem state capture and restoration after a KERNVEIL session, while strictly enforcing the boundary between recoverable local workspace files and irreversible external effects.

## Activation Triggers

Use when:
- Designing or reviewing workspace snapshot/preimage capture, session journal state machines, rollback plans, or post-session conflict resolution.
- Auditing whether a claim about "undo" or "rollback" honestly scopes reversible vs irreversible actions.

Do not use for:
- General SQLite/atomic-file durability primitives (pair with `kernveil-durable-storage`).
- Kernel process/filesystem containment during execution (pair with `kernveil-sandbox-engineering`).

## Engineering Guidance

### 1. Explicit Recovery Boundary (No Universal Rollback)
- **Recoverable (only if explicitly enrolled and captured before mutation):** regular files, directories, and explicitly supported metadata (mode bits where filesystem permits) under explicitly enrolled workspace roots.
- **NOT universally reversible (must NEVER be claimed as rollbackable):**
  - Outbound network requests, webhooks, API calls, emails, git pushes, cloud mutations.
  - Exfiltrated secrets or leaked credentials (require rotation/revocation, not file restore).
  - External databases, message queues, third-party SaaS state, or processes modifying paths outside enrolled roots.
  - Side effects of arbitrary package install scripts or external MCP servers.
- Record irreversible actions explicitly in session evidence and report them clearly in any rollback summary.

### 2. Enrollment, Preimage Capture, and Storage Integrity
- **Enrolled roots:** define explicit canonical root directories opened via retained directory handles (`os.Root` / `openat2`), with explicit filesystem/object-type rules, byte/file-count quotas, and retention bounds. Refuse enrollment of root `/`, system directories, or DrvFs/unsupported mounts if safety invariants cannot be held.
- **Capture before effect:** capture the file's preimage bytes, SHA-256 digest, object type (regular file / absent / directory / symlink), inode/device identity (where supported), mode, and session ownership **durably before** permitting the mutating operation. If preimage capture fails (quota exceeded, disk full, I/O error), fail closed and deny the mutation when rollback protection is mandatory.
- **Protect backup integrity and confidentiality:** store preimages in an isolated `0700` directory (files `0600`) outside the sandboxed agent's write scope, bound by content-addressed SHA-256 digests and journal integrity records. Never expose preimage storage inside the agent's writable workspace!

### 3. Retained-Handle Safety (Symlinks, Hardlinks, Mounts, Renames)
- Never resolve restore paths by string concatenation + `os.WriteFile`; always traverse strictly relative to the enrolled root's retained directory handle (`os.Root` / `openat2` with `RESOLVE_BENEATH`).
- **Reject symlink escapes and hardlink traps:**
  - Before writing/restoring, verify target is not a symlink pointing outside enrolled root (use `O_NOFOLLOW` / `fstat` check on opened FD).
  - Detect multi-linked files (`nlink > 1`): overwriting a hardlinked file in place mutates an external link outside the enrolled root! Always replace via atomic temp-file + `rename` inside the same enrolled directory rather than truncating in place.
  - Reject crossing mount points (`st_dev` change) and special object types (FIFOs, sockets, device nodes).

### 4. Postimage Comparison and Concurrent-Change Conflict Detection
- Record the expected **postimage** (digest + identity) produced by the KERNVEIL session.
- **Before restoring any file**, compute the current live file's digest and object type:
  - If current state matches recorded postimage -> safe to restore preimage (or delete if preimage was `absent`).
  - If current state **already matches** preimage -> idempotent no-op (verify and record).
  - If current state matches **neither** preimage nor postimage -> **CONFLICT** (concurrent edit by user or external tool!). **NEVER silently overwrite a conflicted file.** Abort or isolate per an explicit, dry-run-previewed conflict plan and report exact conflicting paths, expected postimage hash, and observed hash.
- Re-check authorization and enrolled-root invariants before applying a restoration plan.

### 5. Journaled State Transitions and Partial Failure Handling
- Persist rollback execution as a durable state machine (`PLANNED` -> `IN_PROGRESS` -> `APPLIED` / `CONFLICT` / `PARTIAL_FAILURE`) with per-file status.
- Stage replacement files in the same filesystem/directory (`0600`/original mode), verify restored bytes against recorded preimage SHA-256, `fsync`, atomic `rename`, and `fsync` parent dir (`kernveil-durable-storage`).
- Support idempotent retry after crash; **never delete preimages or journals to conceal a partial failure**. Retain complete recovery evidence.

## Security Invariants

- Restoration cannot escape enrolled roots via symlinks, hardlinks, `..`, rename races, or mount boundaries.
- Concurrent external edits are always surfaced as explicit conflicts, never silently clobbered.
- Mandatory preimage capture failures fail closed before the protected mutation runs.
- Irreversible external effects are explicitly declared unsupported for rollback.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Claiming "full session rollback" when MCP/network calls occurred | Misleads operators; external effects and leaked secrets persist | Explicitly report irreversible effects alongside local FS restore |
| Truncating target file in place during restore | Mutates hardlinked files outside workspace and corrupts on mid-write crash | Stage new file in same dir, verify SHA-256, `fsync`, atomic `rename` |
| Restoring without checking live file against recorded postimage | Silently destroys concurrent human edits made after the session | Compare live digest to postimage; flag mismatches as conflicts |
| Storing backups inside `.kernveil-backup/` writable by the agent | Malicious agent modifies backups to plant payloads on rollback | Store preimages outside agent write scope with digest verification |
| Deleting backup archive on partial restore error | Destroys recovery evidence and prevents safe retry | Retain backups and journal until complete verified closure |

## Required Verification Procedures

1. Crash-injection tests at every phase (capture, apply, verify, cleanup) confirming idempotent recovery and intact preimages.
2. Conflict tests: external edit after session, file replaced by directory/symlink, missing file, already-reverted file.
3. Escape probes: symlink swap during restore, hardlink with external link (`nlink > 1`), cross-device rename (`EXDEV`), quota/disk-full, corrupt preimage digest.
4. Report test confirming irreversible effects (network/MCP/external) are prominently marked non-recoverable.

## Explicit Limitations

- Covers only explicitly enrolled local filesystems; POSIX inode/mode/atomic-rename semantics degrade on WSL2 DrvFs (`/mnt/c`) and network filesystems.
- Cannot detect or reverse mutations performed by processes outside KERNVEIL mediation.

## Authoritative References

- [Traversal-Resistant File APIs (`os.Root`)](https://go.dev/blog/osroot)
- [Linux Kernel Landlock Documentation](https://docs.kernel.org/userspace-api/landlock.html)
- [SQLite Atomic Commit (Durability Principles)](https://sqlite.org/atomiccommit.html)

## Acceptance Criteria

- Enrolled-root boundaries, pre/postimage digest verification, conflict reporting, and hardlink/symlink escape defenses are proven by automated tests.
- Partial recovery states are durable, retryable, and never discard evidence.
- Documentation and CLI output explicitly distinguish recoverable FS changes from irreversible external effects.
