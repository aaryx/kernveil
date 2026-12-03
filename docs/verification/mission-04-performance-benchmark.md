# Mission 04 Performance & 10,000-Decision Endurance Report

**Host CPU:** AMD Ryzen 5 5600H (12 logical cores, Windows AMD64)  
**Benchmark Command:** `scripts\dev\go.ps1 test -run='^$' -bench='Benchmark(CapabilityIssueAndVerify|SessionVerify|PolicyEvaluate|AuditAppend)' -benchmem -count=3 ./internal/authorization ./internal/policy ./internal/audit`

## Measured Microbenchmarks (`-count=3`)

| Benchmark | Iterations | Latency Range (`ns/op`) | Alloc Bytes (`B/op`) | Allocs (`allocs/op`) | Notes |
|---|---:|---:|---:|---:|---|
| `BenchmarkCapabilityIssueAndVerify-12` | 2,029–2,337 | `488,234 – 502,133 ns/op` (~0.50 ms) | `38,424 – 39,026 B/op` | `793 – 796` | Full Ed25519ctx issue + VerifyToken + canonical `ActionDigest` |
| `BenchmarkSessionVerify-12` | 1,280–1,308 | `903,096 – 908,541 ns/op` (~0.91 ms) | `16,858 – 16,875 B/op` | `199` | Lock acquire, JSON load, clock-floor check, Ed25519ctx verify |
| `BenchmarkPolicyEvaluate-12` | 977,875–1,554,584 | `766.8 – 1,525 ns/op` | `256 B/op` | `7` | Deterministic sorted rule evaluation (zero allocations on strings) |
| `BenchmarkAuditAppend-12` | 402–1,054 | `1,173,334 – 3,259,975 ns/op` (~1.17–3.26 ms) | `7,509 – 7,546 B/op` | `167 – 168` | Canonical SHA-256 hash chain + durable `fsync` |

## 10,000-Decision Endurance Test (`TestAuthorization10kDecisionEndurance`)

- **Workload:** `10,000` sequential `authorization.Service.AuthorizeAction` evaluations (alternating verified cryptographic session fast-path and unapproved `REQUIRE_APPROVAL` requests against a bounded queue under `testing`).
- **Measured Latency:** `p50 = 1.5524 ms`, `p95 = 13.7334 ms`, `p99 = 15.2029 ms` (total `27.00s` non-race; `58.45s` full package run under `-race`).
- **Correctness:** `unauthorized = 0` (`100%` of unapproved `REQUIRE_APPROVAL` calls denied fail-closed).
