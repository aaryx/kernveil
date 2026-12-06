# KERNVEIL Mission 09.1 — Performance Benchmark Report (`Task 20`)

Measured directly after final Mission 09.1 code edits (`task-7867`) on `AMD Ryzen 5 5600H` (12 threads), Go `go1.27.4` (`CGO_ENABLED=0`), across `windows/amd64` and WSL2 `linux/amd64` (`6.6.87.2-microsoft-standard-WSL2`).

| Scope | Benchmark | Platform | Iterations | Latency (`ns/op`) | Allocations / op | Status |
|---|---|---|---:|---:|---|---|
| Policy Engine | `BenchmarkPolicyEvaluate-12` | `windows/amd64` | `1,315,491` | `902.6 ns/op` | `256 B/op`, `7 allocs/op` | **PASS** |
| Durable Audit | `BenchmarkAuditAppend-12` | `windows/amd64` | `885` | `1,303,172 ns/op` (`1.30ms`, synchronous lock+fsync) | `8,096 B/op`, `186 allocs/op` | **PASS** |
| Rooted Sigstore | `BenchmarkSigstoreVerifyRooted-12` | `windows/amd64` | `176` | `6,824,560 ns/op` (`6.82ms` offline TUF+Rekor+Fulcio verify) | `600,441 B/op`, `4,958 allocs/op` | **PASS** |
| Mediated MCP Proxy | `BenchmarkGatewayMediatedToolCall-12` | `windows/amd64` | `279` | `3,975,524 ns/op` (`3.98ms` full gateway + audit) | `31,212 B/op`, `657 allocs/op` | **PASS** |
| Kernel Confinement | `BenchmarkConfinedLaunch-12` | WSL2 `linux/amd64` | `31` | `32,380,338 ns/op` (`32.38ms` full 6-NS+Landlock+seccomp launch) | `1,040,370 B/op`, `12,322 allocs/op` | **PASS** |

*Note:* For historical full 28-benchmark inventory on identical hardware see [mission-09-performance-report.md](mission-09-performance-report.md). Native `linux/arm64` and macOS benchmarks remain **`NOT TESTED`**.
