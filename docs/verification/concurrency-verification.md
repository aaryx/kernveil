# KERNVEIL — Concurrency & Race Verification Report (Mission 00.1)

**Verification Date:** 2026-11-29  
**Race Detector Compiler:** Workspace-local MinGW-w64 `gcc.exe 16.2.0` (`x86_64-posix-seh-ucrt`) + `go1.27.4 windows/amd64` (`CGO_ENABLED=1`)

## Full Suite `-race` Execution

Executed via [`scripts/dev/verify.ps1`](file:///d:/Project/KERNVEIL/scripts/dev/verify.ps1) (`go test -count=1 -race -timeout=180s ./...`):

| Package | Result | Duration |
| :--- | :--- | :--- |
| `github.com/kernveil/kernveil/cmd/kernveil` | `[no test files]` | — |
| `github.com/kernveil/kernveil/internal/audit` | `PASS` | `2.120s` |
| `github.com/kernveil/kernveil/internal/cli` | `PASS` | `2.276s` |
| `github.com/kernveil/kernveil/internal/config` | `PASS` | `1.488s` |
| `github.com/kernveil/kernveil/internal/execution` | `PASS` | `2.476s` |
| `github.com/kernveil/kernveil/internal/gateway` | `PASS` | `1.700s` |
| `github.com/kernveil/kernveil/internal/identity` | `PASS` | `1.471s` |
| `github.com/kernveil/kernveil/internal/policy` | `PASS` | `1.549s` |
| `github.com/kernveil/kernveil/internal/protocol` | `PASS` | `1.533s` |
| `github.com/kernveil/kernveil/internal/registry` | `PASS` | `2.008s` |
| `github.com/kernveil/kernveil/internal/supplychain` | `PASS` | `2.035s` |
| `github.com/kernveil/kernveil/tests/adversarial` | `PASS` | `1.536s` |
| `github.com/kernveil/kernveil/tests/integration` | `PASS` | `1.536s` |

## Targeted Concurrency Stress (`-count=10 -race`)

Command: `& 'D:\Project\KERNVEIL\scripts\dev\go.ps1' test -count=10 -race -timeout=180s ./internal/gateway ./internal/audit ./tests/integration ./tests/adversarial`

| Package | Iterations | Result | Total Duration |
| :--- | :--- | :--- | :--- |
| `internal/gateway` | `10` | `PASS` (0 races) | `3.224s` |
| `internal/audit` | `10` | `PASS` (0 races) | `3.520s` |
| `tests/integration` | `10` | `PASS` (0 races) | `1.832s` |
| `tests/adversarial` | `10` | `PASS` (0 races) | `1.815s` |

## Real Concurrency Bugs Caught & Fixed During Mission 00.1

- **`readUpstreamLoop` synchronous pipe write deadlock (`DEF-008`):** Replaced blocking `writeUpstream` inside `readUpstreamLoop` with bounded outbound channel `upOutCh`, dedicated `writeUpstreamLoop` writer goroutine, and non-blocking `writeUpstreamNonBlocking` for upstream error replies.
- **`Gateway.Run` hang on upstream disconnect (`DEF-009`):** Decoupled `upstreamWG` (`writeUpstreamLoop`, `readUpstreamLoop`) from `readClientLoop` wait on stdin, draining `errCh` cleanly and returning `ctx.Err()` on shutdown.
