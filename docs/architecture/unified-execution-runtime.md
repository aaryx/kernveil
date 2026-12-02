# KERNVEIL Unified Execution Runtime Architecture

**Packages:** `internal/runtimeexec`, `internal/sandbox`, `internal/execution`, `internal/gateway`, `internal/installer`, `internal/cli`  
**Status:** Implemented (`0.3.1-mission03.1`); Linux `CONFINED` verified on WSL2 `6.6.87.2-microsoft-standard-WSL2` (`x86_64`), portable `UNCONFINED` verified on Windows & WSL2.

## 1. Unified Execution Flow

```text
  cli proxy / cli tools / cli run / installer Mediator
                          |
              runtimeexec.Spec / Validate
                          |
        +-----------------+-----------------+
        |                                   |
  ModeUnconfined                       ModeConfined
  (GATEWAY / MONITOR)            (linux/amd64 only; fail closed elsewhere)
        |                                   |
  execution.Start                  sandbox.prepareLaunch
  (stripped env,                   - Profile.Validate() + ValidateHostContext()
   no shell,                       - resolveExecutable() + allowlist match
   64 KiB stderr ring)             - Shared AuditJournal OutcomeSandboxAuthorized
        |                          - EnsureTmpDir (owner 0700)
        |                                   |
        |                          sandbox two-phase handshake
        |                          - clone(USER|NS|PID|NET|IPC|UTS), uid 65534
        |                          - stage2: rlimits, Landlock, no_new_privs, seccomp, probes
        |                          - supervisor /proc attest + SessionID + Digest check
        |                          - single-byte ACK -> syscall.Exec
        +-----------------+-----------------+
                          |
              Streaming Stdin / Stdout / Ring-Buffered Stderr
                          |
              Shutdown() -> Process-Group Reap -> Shared Audit Outcome + SessionRecord
```

## 2. Shared Component Ownership

| Concern | Authoritative Owner | Consumed By |
| :--- | :--- | :--- |
| Subprocess boundary selection & handle | [`internal/runtimeexec`](../../internal/runtimeexec/runtimeexec.go) | `cli` (`proxy`, `tools`), `installer` |
| Kernel confinement & session persistence | [`internal/sandbox`](../../internal/sandbox/launcher_linux.go) | `runtimeexec`, `cli` (`run`, `sandbox`, `session`) |
| Unconfined controlled exec | [`internal/execution`](../../internal/execution/execution.go) | `runtimeexec` (`ModeUnconfined`) |
| MCP JSON-RPC protocol & tool policy | [`internal/gateway`](../../internal/gateway/gateway.go) | `cli` (`proxy`) via `PipeEndpoint` |
| Supply-chain plan & installer preconditions | [`internal/installer`](../../internal/installer/installer.go) | `cli` (`install apply`) via `ConfinedRunner` / `OSRunner` |
| Hash-chained audit sequence | [`internal/audit`](../../internal/audit/audit.go) | Shared single `*audit.Journal` instance passed across callers |

## 3. Domain Separation Guarantees

- MCP tool authorization digests (`kernveil-tool-fingerprint-v1`), supply-chain installation plan digests, and sandbox profile canonical SHA-256 digests remain strictly separated in type and domain.
- `ModeConfined` checks `sandbox.CheckSupported()` and host-context constraints **before** any process spawn or `OutcomeAuthorized` log, and never falls back to `ModeUnconfined`.
- Diagnostic output from `stage2` and upstream `stderr` is isolated to `stderr` ring buffers; `stdout` carries strictly JSON-RPC 2.0 traffic in `proxy` and `tools`.
