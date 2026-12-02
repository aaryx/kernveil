# KERNVEIL — Performance Baseline (Mission 00.1)

**Execution Date:** 2026-11-29  
**Host Platform:** `windows/amd64`  
**CPU:** `AMD Ryzen 5 5600H with Radeon Graphics` (12 logical processors)  
**Go Toolchain:** `go1.27.4 windows/amd64`  
**Command Executed:**
```powershell
& 'D:\Project\KERNVEIL\scripts\dev\go.ps1' test '-run=^$' '-bench=.' -benchmem -count=5 ./internal/policy ./internal/protocol ./internal/audit ./internal/supplychain ./tests/integration
```

## Measured Micro- & Integration Benchmarks (5 Runs Each)

| Benchmark | Package | Range (`ns/op`) | Median (`ns/op`) | Bytes/op | Allocs/op | Workload Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BenchmarkPolicyEvaluate-12` | `internal/policy` | `475.4 – 495.0` | `480.7` (~`0.48 µs`) | `96` | `3` | Deterministic rule evaluation with argument prefix/deny constraints |
| `BenchmarkParseMessage-12` | `internal/protocol` | `3274 – 3565` | `3358` (~`3.36 µs`) | `2051` | `48` | Bounded JSON-RPC 2.0 `tools/call` parsing + strict duplicate-key & depth validation |
| `BenchmarkAuditAppend-12` | `internal/audit` | `1132113 – 1173590` | `1133412` (~`1.13 ms`) | `5659 – 5701` | `132` | Canonical JSON serialization + SHA-256 chain computation + Windows NTFS `f.Sync()` |
| `BenchmarkSupplyChainEval-12` | `internal/supplychain` | `110731 – 116520` | `115464` (~`115.5 µs`) | `9369 – 9519` | `107` | Mock local TLS/HTTP JSON fetch + metadata normalization + age policy evaluation |
| `BenchmarkGatewayMediatedToolCall-12` | `tests/integration` | `2374069 – 2534722` | `2392872` (~`2.39 ms`) | `24940 – 25036` | `509` | End-to-end `io.Pipe` round-trip: parse + policy + pre-dispatch `f.Sync()` + upstream + outcome `f.Sync()` |

## Live Subprocess Proxy Endurance Throughput

Measured separately in [`docs/verification/endurance-test-report.md`](file:///d:/Project/KERNVEIL/docs/verification/endurance-test-report.md) (`1,000` mixed requests over live OS pipes `.artifacts/kernveil.exe proxy -- .artifacts/mockmcp.exe`):
- Elapsed wall time: `1.292s` (`773.92 req/s` end-to-end across mixed allowed + denied + malformed traffic, including `1,000` persisted `f.Sync()` audit records).
- Linux kernel/ext4 performance remains unmeasured (`NOT RUN`) until executed on a Linux environment.
