# Mission 06 Bounded Endurance & Concurrency Stress Report

**Mission Version:** `0.6.0-mission06`

## 1. Bounded Endurance Campaigns

| Campaign | Platform | Volume & Mix | Key Invariants Verified | Observed Result | Verdict |
|---|---|---|---|---|---|
| `TestMission01_Endurance` | Windows `-race` (`KERNVEIL_ENDURANCE=1`) | **10,000** mediated gateway ops (`6,000` allow, `1,500` policy deny, `1,000` schema reject, `700` cap reject, `800` catalog refresh) | `unexpected = 0`, `audit_records = 16,001`, chain intact, `goroutines: 2 -> 3` | Elapsed `39.5027081s` | **PASS** (`49.79s`) |
| `TestMission02Endurance` | Windows `-race` (`KERNVEIL_ENDURANCE=1`) | **10,000** supply-chain policy evaluations (`5,000` allowed, `5,000` denied) | Zero wrong decisions, `goroutines: 2/2` | Elapsed `716.3291ms` | **PASS** (`0.72s`) |
| `TestAuthorization10kDecisionEndurance` | Windows (`KERNVEIL_ENDURANCE=1`) | **10,000** cryptographic session + capability authorization checks | `unauthorized = 0`, `p50 = 999.5µs`, `p95 = 9.3686ms`, `p99 = 12.546ms` | Elapsed `17.40s` | **PASS** (`17.950s`) |
| `TestEndurance_ConfinedLaunches` | Linux WSL2 `docker-desktop` (`KERNVEIL_ENDURANCE_N=200`) | **200** consecutive `CONFINED` launches (namespaces + Landlock ABI 3 + seccomp + rlimits) | All 200 attested and reaped cleanly (`mean=36ms p50=38ms p95=50ms p99=60ms max=61ms`) | Elapsed `7.30s` | **PASS** |

## 2. Adversarial Concurrency & Goroutine-Leak Stress (`tests/adversarial`, `-race`)
- **`TestAdversarial_ConcurrencyStressAndGoroutineLeakBounds` (`0.46s`):** Parallel tool calls + concurrent catalog refreshes + policy checks + session/approval checks under `-race`, verifying strict post-close goroutine convergence (`runtime.NumGoroutine` within leak threshold) -> **PASS**.
- **`TestAdversarial_CancellationRaceAndUpstreamDisconnect` (`0.03s`):** Context cancellation racing upstream pipe closure cleanly unwinds pending frames -> **PASS**.
- **`TestAdversarial_DuplicateRequestIDsRejected` (`0.01s`):** Duplicate JSON-RPC request IDs rejected fail-closed -> **PASS**.
