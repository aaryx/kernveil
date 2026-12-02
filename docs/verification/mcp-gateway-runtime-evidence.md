# KERNVEIL — MCP Gateway Runtime Evidence (Mission 00.1)

**Verification Date:** 2026-11-29  
**Components Verified:** `internal/protocol`, `internal/identity`, `internal/gateway`, `internal/execution`, `tests/integration`, `tests/adversarial`, live `.artifacts/kernveil.exe proxy -- .artifacts/mockmcp.exe`

## Protocol & Gateway Bugs Discovered and Fixed During Mission 00.1

1. **JSON-RPC Error Response `"id": null` Rejection (`DEF-007`):**
   - [`internal/protocol/protocol.go`](file:///d:/Project/KERNVEIL/internal/protocol/protocol.go) (`validateID`) previously rejected `"id": null` on all messages, causing valid JSON-RPC 2.0 Parse Error responses emitted by upstream (`NewErrorResponse(null, -32700, ...)`) to fail parsing.
   - Fixed `validateID(raw, allowNull)` so `"id": null` is accepted solely on error responses (`!hasMethod && hasError && !hasResult`) while still forbidding `null` on requests and success responses.
2. **Bidirectional `io.Pipe` Deadlock on Upstream Error Replies (`DEF-008`):**
   - [`internal/gateway/gateway.go`](file:///d:/Project/KERNVEIL/internal/gateway/gateway.go) (`readUpstreamLoop`) previously wrote error responses synchronously inside `readUpstreamLoop`, risking deadlock when upstream concurrently wrote while awaiting reads.
   - Added bounded outbound queue `upOutCh` (`writeUpstreamLoop` single-writer goroutine) and non-blocking `writeUpstreamNonBlocking`.
3. **Gateway Hang on Mid-Flight Upstream Disconnect (`DEF-009`):**
   - [`internal/gateway/gateway.go`](file:///d:/Project/KERNVEIL/internal/gateway/gateway.go) (`Gateway.Run`) waited unconditionally on `readClientLoop` when upstream crashed mid-session.
   - Separated `upstreamWG` from `readClientLoop` and added `if ctx.Err() != nil { return ctx.Err() }` checks immediately after `ReadLineBounded` in both read loops so upstream disconnect and client EOF tear down cleanly without hangs or spurious `ErrClosedPipe` errors.

## Verified Behavioral Evidence

| Invariant / Behavior | Evidence Source | Result |
| :--- | :--- | :--- |
| Stdout reserved strictly for valid JSON-RPC 2.0; logs isolated to stderr | `TestGateway_EndToEndMediationAndSecurityInvariants`, 7-frame real `kernveil.exe proxy` run, 1,000-call endurance run | `PASS` |
| Pre-init `tools/call` and `tools/list` denied fail-closed | `tests/integration/gateway_e2e_test.go` | `PASS` |
| Unsupported server-initiated requests (e.g. `sampling/createMessage`) blocked and logged | `tests/integration/gateway_e2e_test.go` | `PASS` |
| Tool schema/description drift detected via canonical SHA-256 fingerprint and blocked | `tests/integration/gateway_e2e_test.go` (`FailOnToolSchemaDrift`) | `PASS` |
| Mandatory pre-dispatch audit failure aborts upstream dispatch fail-closed | `tests/integration/gateway_e2e_test.go`, `MUT-03` killed | `PASS` |
| `MONITOR` mode forwards denied calls with `MONITOR_WOULD_DENY` audit record | `TestGateway_MonitorModePingAndNotifications` | `PASS` |
| Oversized frames (`> max_message_bytes`) terminate session fail-closed with `ErrFrameTooLarge` | `TestGateway_OversizedFrameTerminatesSessionFailClosed`, `MUT-06` killed | `PASS` |
| Upstream timeout & `max_in_flight_requests` saturation handled deterministically | `TestGateway_TimeoutAndMaxInFlight` | `PASS` |
| Real subprocess spawning, minimal `BuildEnv`, stderr ring buffer, and `Shutdown()` | `TestStartAndShutdown_RealSubprocessHelper` (`internal/execution`) | `PASS` |
| Real `kernveil.exe proxy -- mockmcp.exe` E2E (`initialize`, `tools/list`, allowed `fs_read`, denied `shell_exec`, arg-denied `fs_read`, denied `unknown_tool`, malformed `-32700`) | Python OS-pipe acceptance harness | `PASS` |

## Honest Scope Notes

- Gateway mediates MCP JSON-RPC 2.0 stdio transport (`initialize`, `ping`, `tools/list`, `tools/call`, `notifications/initialized`, `notifications/cancelled`, `notifications/tools/list_changed`).
- Unsupported methods fail closed (`-32601`).
- Upstream subprocesses run under minimized environment variables (`BuildEnv`) and Windows/Unix termination hooks, **not** OS kernel sandboxes (`CONFINED` mode is not implemented in Mission 00/00.1).
