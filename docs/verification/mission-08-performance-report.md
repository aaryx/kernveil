# Mission 08 Performance Benchmark Report (`v0.8.0-rc.1`)

**Environment:** Windows/amd64, AMD Ryzen 5 5600H (12 logical CPUs), Go `1.27.4`  
**Command:** `go test -run=^$ -bench=. -benchmem ./internal/policy ./internal/supplypolicy ./internal/gateway ./internal/authorization ./internal/audit ./internal/snapshot ./internal/recovery ./internal/provenance ./internal/typosquat ./internal/netguard`

| Benchmark | Iterations | Latency (`ns/op`) | Allocations | Notes |
|---|---:|---:|---:|---|
| `BenchmarkPolicyEvaluate-12` | 1,000,000 | `1,315` (`~1.3 µs`) | `256 B/op`, `7 allocs` | Deterministic default-deny rule evaluation |
| `BenchmarkCapabilityIssueAndVerify-12` | 2,114 | `478,386` (`~0.48 ms`) | `38,575 B/op`, `797 allocs` | Mint + Ed25519ctx verify scoped token |
| `BenchmarkSessionVerify-12` | 2,271 | `470,745` (`~0.47 ms`) | `16,693 B/op`, `202 allocs` | Cryptographic session verification |
| `BenchmarkAuditAppend-12` | 919 | `1,258,825` (`~1.26 ms`) | `8,053 B/op`, `186 allocs` | Hash-chained append + `fsync` durability |
| `BenchmarkAuditVerify10000Records-12` | 6 | `195,888,833` (`~195.9 ms`) | `83,113,698 B/op`, `1,781,602 allocs` | Full 10,000-record chain verification |
| `BenchmarkSnapshotCreate100-12` | 16 | `63,442,306` (`~63.4 ms`) | `5,270,948 B/op`, `26,461 allocs` | `os.Root` 100-file workspace snapshot |
| `BenchmarkSnapshotCreate1000-12` | 2 | `553,018,450` (`~553.0 ms`) | `51,645,764 B/op`, `245,580 allocs` | `os.Root` 1,000-file workspace snapshot |
| `BenchmarkSnapshotCreate10000-12` | 1 | `5,415,468,400` (`~5.42 s`) | `504,600,800 B/op`, `2,433,569 allocs` | `os.Root` 10,000-file workspace snapshot |
| `BenchmarkEvaluate-12` (`typosquat`) | 21,408 | `57,479` (`~57.5 µs`) | `48,173 B/op`, `615 allocs` | Deterministic distance/confusable check |

*(Linux confined spawn endurance latency measured separately in [mission-08-endurance-report.md](mission-08-endurance-report.md): `55 ms` mean across 500 launches.)*
