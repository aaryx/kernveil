# KERNVEIL Mission 09.1 — Endurance & Stability Report (`Task 20`)

All endurance suites executed cleanly after final code edits (`task-7867`) with zero authorization bypasses, zero recovery leaks, and zero leaked goroutines.

| Suite | Environment | Scale | Observed Metrics | Outcome |
|---|---|---|---:|---|
| `TestAuthorization10kDecisionEndurance` (`internal/authorization`) | `windows/amd64` (`21.738s`) | `10,000` decisions | `unauthorized=0`, `p50=1.0379ms`, `p95=12.2302ms`, `p99=14.8785ms` | **PASS** |
| `TestRecoveryPlanExpirationAndEndurance100Cycles` (`internal/recovery`) | `windows/amd64` (`8.489s`) | `100` snapshot/plan/apply cycles | Clean conflict/expiration & restore | **PASS** |
| `TestM081_LongDurationEndurance` (`KERNVEIL_LONG_ENDURANCE=1`, `tests/integration`) | `windows/amd64` (`257.409s`) | `1,000,000` policy + `100,000` audit fsyncs + `10,000` MCP calls + `200` Sigstore verifications | Policy `673ms` (`1,486,811 ops/s`); Audit `3m33.371s` append + `3.249s` verify (`67,555,337 B`, `675 B/rec`); MCP `37.84s` (`264 ops/s`, `p50=3.053ms`, `p99=7.522ms`, `max=13.5854ms`, `19,800` audit records); Sigstore `1.356s` (`147.5 ops/s`, `p50=6.518ms`); `goroutines_before=2 -> goroutines_after=2`; `heap_alloc_before_kb=1389 -> after=2027` (`1363` GCs) | **PASS** |
| `TestEndurance_ConfinedLaunches` (`KERNVEIL_ENDURANCE_N=500`, `internal/sandbox`) | WSL2 `linux/amd64` (`33.18s`) | `500` confined Linux subprocesses | `mean=66ms`, `p50=63ms`, `p95=115ms`, `p99=135ms`, `max=177ms` | **PASS** |
