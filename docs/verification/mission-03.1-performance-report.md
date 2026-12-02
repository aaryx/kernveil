# Mission 03.1 Performance & Benchmark Report

**Host CPU:** AMD Ryzen 5 5600H with Radeon Graphics (`12` logical cores)  
**Measurement Protocol:** `-bench=. -benchmem -count=5` (`GOOS=windows` portable suite; `docker-desktop` WSL2 `Linux 6.6.87.2-microsoft-standard-WSL2` for confined Linux launch).

---

## 1. Windows Portable Core Benchmarks (5 runs each)

| Benchmark | Observed Latency Range (`ns/op` or `ms/op`) | Memory / Allocs |
|---|---|---|
| `BenchmarkPolicyEvaluate` (`internal/policy`) | `726.0 – 755.5 ns/op` | `256 B/op`, `7 allocs/op` |
| `BenchmarkPolicyEvaluate` (`tests/integration`) | `358.1 – 369.8 ns/op` | `160 B/op`, `5 allocs/op` |
| `BenchmarkParseMessage` (`internal/protocol`) | `3,525 – 4,399 ns/op` | `2,051 B/op`, `48 allocs/op` |
| `BenchmarkParseMessage` (`tests/integration`) | `3,714 – 4,281 ns/op` | `2,020 B/op`, `47 allocs/op` |
| `BenchmarkSchemaValidate` (`tests/integration`) | `2,257 – 2,359 ns/op` | `1,089–1,090 B/op`, `19 allocs/op` |
| `BenchmarkFingerprintCompute` (`tests/integration`) | `16,108 – 17,045 ns/op` | `6,899–6,901 B/op`, `171 allocs/op` |
| `BenchmarkCatalogLookup` (`tests/integration`) | `37.05 – 37.18 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkTrustEvaluate` (`tests/integration`) | `25,368 – 27,885 ns/op` | `288 B/op`, `2 allocs/op` |
| `BenchmarkProfileDecodeValidateDigest` (`internal/sandbox`) | `26,111 – 44,137 ns/op` | `13,255–13,261 B/op`, `188 allocs/op` |
| `BenchmarkAuditAppend` (`internal/audit`) | `1.134 – 1.188 ms/op` | `7,040–7,083 B/op`, `148 allocs/op` |
| `BenchmarkAuditAppendDurable` (`tests/integration`) | `1.155 – 1.202 ms/op` | `5,820–5,824 B/op`, `142 allocs/op` |
| `BenchmarkGatewayMediatedToolCall` (`tests/integration`) | `2.406 – 2.596 ms/op` | `28,696–28,877 B/op`, `579–580 allocs/op` |
| `BenchmarkGatewayEndToEnd` (`tests/integration`) | `2.511 – 2.624 ms/op` | `35,831–35,947 B/op`, `695–696 allocs/op` |
| `BenchmarkSupplyPolicyEvaluate` (`tests/integration`) | `521.3 – 531.3 ns/op` | `136 B/op`, `4 allocs/op` |
| `BenchmarkSupplyChainEval` (`internal/supplychain`) | `218,029 – 230,057 ns/op` | `18,332–18,491 B/op`, `203–204 allocs/op` |
| `BenchmarkPlanDigest` (`tests/integration`) | `54,332 – 58,984 ns/op` | `25,661–25,670 B/op`, `474 allocs/op` |
| `BenchmarkNPMGraphParse` (`tests/integration`) | `900.2 – 930.7 us/op` (`48.44 – 50.08 MB/s`) | `605,944–606,077 B/op`, `7,093–7,095 allocs/op` |
| `BenchmarkArtifactHash` (`tests/integration`) | `5.584 – 5.832 ms/op` (`1,798 – 1,878 MB/s`) | `33,504 B/op`, `11 allocs/op` |

---

## 2. Linux WSL2 Confined Launch Benchmark (`BenchmarkConfinedLaunch`)

Executed in `docker-desktop` WSL2 (`Linux 6.6.87.2-microsoft-standard-WSL2 x86_64`) across 5 runs (`BenchmarkConfinedLaunch-12`):
- **Observed range:** `23.31 – 23.69 ms/op` (`940k–988k B/op`, `14.3k–15.2k allocs/op`) per full `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS` + Landlock ABI 3 + seccomp + two-phase attestation + `exec` launch cycle.
