# Mission 06 Performance & Microbenchmark Report

**Mission Version:** `0.6.0-mission06`
**Host CPU (`go test` header):** `AMD Ryzen 5 5600H with Radeon Graphics` (`12` hardware threads, Windows `amd64`) + Docker Desktop WSL2 (`Linux 6.6.87.2-microsoft-standard-WSL2`, Linux `CONFINED` endurance).
**Key Performance Engineering Fix (`internal/approval/approval.go`):** Eliminated O(N^2) filesystem directory re-scans (`countPendingUnlocked` + `terminalReq` size+mtime cache + `dirsReady` flag). Reduced `internal/recovery` runtime from `>45s` timeout to `~11.95s` (`-race`) / `~18.25s` (`-cover`) and `internal/authorization` to `~29.9s`.

## 1. Security Hot-Path Microbenchmarks (`-benchtime=500ms`)

| Benchmark | Iterations | Latency (`ns/op`) | Throughput / Allocations | Source Package |
|---|---|---|---|---|
| `BenchmarkCatalogLookup` | 13,727,809 | **38.18 ns/op** | `0 B/op`, `0 allocs/op` | `tests/integration` |
| `BenchmarkPolicyEvaluate` | 1,586,464 | **362.1 ns/op** | `160 B/op`, `5 allocs/op` | `tests/integration` |
| `BenchmarkPolicyEvaluate` (unit) | 676,051 | **802.3 ns/op** | `256 B/op`, `7 allocs/op` | `internal/policy` |
| `BenchmarkSchemaValidate` | 271,671 | **2,546 ns/op** | `1,090 B/op`, `19 allocs/op` | `tests/integration` |
| `BenchmarkParseMessage` | 152,664 | **3,695 ns/op** | `2,021 B/op`, `47 allocs/op` | `tests/integration` |
| `BenchmarkParseMessage` (unit) | 165,652 | **4,237 ns/op** | `2,051 B/op`, `48 allocs/op` | `internal/protocol` |
| `BenchmarkFingerprintCompute` | 36,243 | **16,795 ns/op** | `6,903 B/op`, `171 allocs/op` | `tests/integration` |
| `BenchmarkTrustEvaluate` | 23,384 | **25,310 ns/op** | `288 B/op`, `2 allocs/op` | `tests/integration` |
| `BenchmarkProfileDecodeValidateDigest` | 20,181 | **29,804 ns/op** | `13,421 B/op`, `188 allocs/op` | `internal/sandbox` |
| `BenchmarkSupplyPolicyEvaluate` | 14,635 | **40,316 ns/op** | `20,145 B/op`, `328 allocs/op` | `tests/integration` |
| `BenchmarkPlanDigest` | 10,000 | **58,422 ns/op** | `25,669 B/op`, `474 allocs/op` | `tests/integration` |
| `BenchmarkEvaluate` (Typosquat) | 6,579 | **94,062 ns/op** | Deterministic (`0` ML/network) | `internal/typosquat` |
| `BenchmarkSupplyChainEval` | 2,272 | **229,303 ns/op** | `21,779 B/op`, `210 allocs/op` | `internal/supplychain` |
| `BenchmarkSessionVerify` | 1,048 | **493,825 ns/op** | `16,700 B/op`, `202 allocs/op` | `internal/authorization` |
| `BenchmarkCapabilityIssueAndVerify` | 990 | **582,885 ns/op** | `39,113 B/op`, `800 allocs/op` | `internal/authorization` |
| `BenchmarkNPMGraphParse` | 627 | **1,048,476 ns/op** | `42.99 MB/s`, `606,287 B/op`, `7,098 allocs/op` | `tests/integration` |
| `BenchmarkAuditAppendDurable` | 510 | **1,167,014 ns/op** | `7,846 B/op`, `180 allocs/op` | `tests/integration` |
| `BenchmarkAuditAppend` | 412 | **1,462,825 ns/op** | `8,054 B/op`, `185 allocs/op` | `internal/audit` |
| `BenchmarkGatewayMediatedToolCall` | 232 | **2,514,888 ns/op** | `30,791 B/op`, `654 allocs/op` | `tests/integration` |
| `BenchmarkGatewayEndToEnd` | 228 | **2,523,018 ns/op** | `37,967 B/op`, `770 allocs/op` | `tests/integration` |
| `BenchmarkArtifactHash` | 100 | **5,536,362 ns/op** | `1,893.98 MB/s`, `33,504 B/op`, `11 allocs/op` | `tests/integration` |
| `BenchmarkSnapshotCreate100` | 8 | **62,525,325 ns/op** (`62.5 ms`) | Bounded workspace snapshot | `internal/snapshot` |
| `BenchmarkAuditVerify10000Records` | 2 | **272,031,950 ns/op** (`272.0 ms`) | 10k-record hash chain verify | `internal/audit` |
| `BenchmarkSnapshotCreate1000` | 1 | **594,107,200 ns/op** (`594.1 ms`) | 1,000-file snapshot | `internal/snapshot` |
| `BenchmarkSnapshotCreate10000` | 1 | **5,484,435,300 ns/op** (`5.48 s`) | 10,000-file snapshot | `internal/snapshot` |

## 2. Production-Representative Latency Distributions (`KERNVEIL_PERF=1`)
- **`TestMission01_LatencyDistribution` (Gateway End-to-End, `n = 1,000`):**
  - `p50 = 2.6046ms`, `p95 = 3.5678ms`, `p99 = 6.0496ms`, `max = 38.5731ms`, `mean = 2.740461ms`, `upstream_calls = 1000` -> **`PASS` (`2.75s`)**.
- **`TestMission02PolicyLatency` (Supply-Chain Policy, `n = 200`):**
  - `p50 = 35.573µs`, `p95 = 50.737µs`, `p99 = 68.365µs`, `mean = 38.55µs` -> **`PASS` (`7.71s`)**.
- **`TestAuthorization10kDecisionEndurance` (`n = 10,000`):**
  - `p50 = 999.5µs`, `p95 = 9.3686ms`, `p99 = 12.546ms`, `unauthorized = 0` -> **`PASS` (`17.40s`)**.
- **`TestEndurance_ConfinedLaunches` (Linux `CONFINED` Sandbox, `n = 200`, WSL2 Docker Desktop):**
  - `mean = 36ms`, `p50 = 38ms`, `p95 = 50ms`, `p99 = 60ms`, `max = 61ms` -> **`PASS` (`7.30s`)**.
