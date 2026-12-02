# ADR-0005: Concurrency Model, Session Lifecycle, and Process Supervision

**Status:** Accepted (Mission 00)

## Context
The stdio MCP gateway handles concurrent bidirectional frames between client and upstream subprocess, request timeouts, `notifications/cancelled`, client EOF, and upstream crashes.

## Decision
1. **Explicit goroutine ownership:** Session startup spawns a bounded set of named loops (client reader, upstream reader, single serialized writer per pipe, bounded in-flight request semaphore `MaxInFlightRequests`) coordinated with `sync.WaitGroup` and a single session `context.Context`.
2. **Per-side correlation tables:** `internal/gateway` rewrites client request IDs into unique monotonic gateway IDs when forwarding upstream, preventing ID collisions or spoofing by compromised upstream servers.
3. **Controlled subprocess supervision (`internal/execution`):** Direct `exec.CommandContext` (zero shell invocation), allowlisted environment, explicit `cwd`, bounded shutdown grace period, and OS-specific process-tree cleanup (`exec_unix.go` `Setpgid` + `-pgid` kill; `exec_windows.go` fallback termination).

## Consequences
- Zero unbounded goroutine-per-message leaks and clean cancellation draining.
- Subprocess supervision does NOT claim kernel sandboxing (`CONFINED` mode awaits Mission 03).
