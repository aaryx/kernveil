# Mission 09 Performance Benchmark & Latency Report (`Task 25`)

**Environment:** AMD Ryzen 5 5600H (12 threads), Go `go1.27.4` (`CGO_ENABLED=0`), `windows/amd64` + WSL2 `linux/amd64` (`6.6.87.2-microsoft-standard-WSL2`).

---

## 1. CLI Binary Sizes & Cold-Start Latency

| Binary Target | Size (bytes) | Cold-Start (`version --json`) | Notes |
|---|---:|---|---|
| `kernveil` (`windows/amd64`) | `30,834,688` B (`29.41 MiB`) | `min=19.12ms`, `p50=29.03ms`, `p95=41.29ms`, `mean=40.24ms` | Direct Windows PE process creation (`20` runs) |
| `kernveil` (`linux/amd64`, native ext4 WSL2) | `30,555,225` B (`29.14 MiB`) | `mean=15.60ms` (`780.0ms` / `50` calls via `/proc/uptime`) | Native Linux ELF startup inside WSL2 |
| `linux/arm64`, `darwin/amd64`, `darwin/arm64` | Compiled in cross-build | **NOT TESTED** at runtime | Cross-compiled only; no local native hardware |

---

## 2. Go Microbenchmarks (`28 / 28`, `-run=^$ -bench=. -benchmem`)

| Package | Benchmark | Iterations | Latency (`ns/op`) | Throughput / Bandwidth | Allocations / op |
|---|---|---:|---:|---|---|
| `tests/integration` | `BenchmarkCatalogLookup-12` | `30,875,712` | `38.95 ns/op` | ~25.7M/s | `0 B/op`, `0 allocs/op` |
| `tests/integration` | `BenchmarkPolicyEvaluate-12` | `2,601,672` | `465.1 ns/op` | ~2.15M/s | `160 B/op`, `5 allocs/op` |
| `internal/policy` | `BenchmarkPolicyEvaluate-12` | `1,447,362` | `830.4 ns/op` | ~1.20M/s | `256 B/op`, `7 allocs/op` |
| `tests/integration` | `BenchmarkSchemaValidate-12` | `319,225` | `3,368 ns/op` | ~297K/s | `1,091 B/op`, `19 allocs/op` |
| `internal/protocol` | `BenchmarkParseMessage-12` | `267,187` | `4,567 ns/op` | ~219K/s | `2,051 B/op`, `48 allocs/op` |
| `tests/integration` | `BenchmarkParseMessage-12` | `250,153` | `5,572 ns/op` | ~179K/s | `2,025 B/op`, `47 allocs/op` |
| `tests/integration` | `BenchmarkFingerprintCompute-12` | `53,173` | `25,125 ns/op` | ~39.8K/s | `6,922 B/op`, `171 allocs/op` |
| `tests/integration` | `BenchmarkTrustEvaluate-12` | `35,616` | `30,198 ns/op` | ~33.1K/s | `288 B/op`, `2 allocs/op` |
| `internal/sandbox` | `BenchmarkProfileDecodeValidateDigest-12` | `38,346` | `32,447 ns/op` | ~30.8K/s | `13,420 B/op`, `188 allocs/op` |
| `internal/supplypolicy` | `BenchmarkSupplyPolicyEvaluate-12` | `24,090` | `49,752 ns/op` | ~20.1K/s | `20,145 B/op`, `328 allocs/op` |
| `internal/typosquat` | `BenchmarkEvaluate-12` | `17,278` | `76,460 ns/op` | ~13.1K/s | `48,175 B/op`, `615 allocs/op` |
| `internal/installplan` | `BenchmarkPlanDigest-12` | `14,533` | `80,358 ns/op` | ~12.4K/s | `25,802 B/op`, `475 allocs/op` |
| `internal/supplychain` | `BenchmarkSupplyChainEval-12` | `3,847` | `260,367 ns/op` | ~3.84K/s | `21,532 B/op`, `210 allocs/op` |
| `internal/authorization` | `BenchmarkSessionVerify-12` | `2,251` | `530,203 ns/op` | ~1.89K/s | `16,683 B/op`, `202 allocs/op` |
| `internal/authorization` | `BenchmarkCapabilityIssueAndVerify-12` | `2,229` | `540,329 ns/op` | ~1.85K/s | `38,550 B/op`, `797 allocs/op` |
| `internal/audit` | `BenchmarkAuditAppend-12` | `938` | `1,213,803 ns/op` | ~824/s | `8,057 B/op`, `186 allocs/op` |
| `tests/integration` | `BenchmarkAuditAppendDurable-12` | `898` | `1,218,835 ns/op` | ~820/s | `7,854 B/op`, `181 allocs/op` |
| `tests/integration` | `BenchmarkNPMGraphParse-12` | `897` | `1,374,529 ns/op` | `32.80 MB/s` | `607,337 B/op`, `7,107 allocs/op` |
| `tests/integration` | `BenchmarkGatewayMediatedToolCall-12` | `438` | `2,612,467 ns/op` (`2.61ms`) | ~383/s | `31,031 B/op`, `656 allocs/op` |
| `tests/integration` | `BenchmarkGatewayEndToEnd-12` | `433` | `2,712,661 ns/op` (`2.71ms`) | ~369/s | `38,005 B/op`, `771 allocs/op` |
| `internal/provenance` | `BenchmarkSigstoreVerifyRooted-12` | `193` | `6,084,814 ns/op` (`6.08ms`) | ~164/s | `597,646 B/op`, `4,951 allocs/op` |
| `tests/integration` | `BenchmarkArtifactHash-12` | `177` | `6,526,516 ns/op` (`6.53ms`) | `1,606.64 MB/s` | `33,504 B/op`, `11 allocs/op` |
| `internal/sandbox` | `BenchmarkConfinedLaunch-12` (`WSL2 linux/amd64`, idle) | `28` | `36,672,447 ns/op` (`36.67ms`) | ~27.3/s | `962,476 B/op`, `11,226 allocs/op` |
| `internal/snapshot` | `BenchmarkSnapshotCreate100-12` | `13` | `77,654,831 ns/op` (`77.7ms`) | — | `5,270,640 B/op`, `26,461 allocs/op` |
| `internal/audit` | `BenchmarkAuditVerify10000Records-12` | `5` | `222,103,580 ns/op` (`222.1ms`) | ~45.0K rec/s | `83,103,948 B/op`, `1,781,474 allocs/op` |
| `internal/snapshot` | `BenchmarkSnapshotCreate1000-12` | `2` | `751,384,450 ns/op` (`751.4ms`) | — | `51,512,540 B/op`, `245,594 allocs/op` |
| `internal/snapshot` | `BenchmarkSnapshotCreate10000-12` | `1` | `7,636,229,900 ns/op` (`7.64s`) | — | `504,612,544 B/op`, `2,433,628 allocs/op` |

**Regression & Posture Comparison vs Mission 08.1:** No performance regression (`GATEWAY` mediated roundtrip improved slightly from `2.63-3.30ms` -> `2.61-2.71ms`; idle `CONFINED` kernel launch remained `~36.7ms/op` with fewer allocations per spawn `11,226` vs `21,421`; rooted Sigstore verification stays ~`6.1ms/op` offline).
