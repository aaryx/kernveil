# Mission 02 — Performance Report

Environment: Windows AMD64, 12 logical processors, workspace Go toolchain, no live network involved.
Commands:

```
go test -run '^$' -bench 'BenchmarkSupplyPolicyEvaluate|BenchmarkArtifactHash|BenchmarkPlanDigest|BenchmarkNPMGraphParse' -benchmem -benchtime=300ms ./tests/integration
KERNVEIL_PERF=1 go test -run TestMission02PolicyLatency -v ./tests/integration
```

## Benchmark results (measured 2026-12-01)

| Workload | ns/op | Memory/op | allocs/op | Throughput |
| --- | --- | --- | --- | --- |
| `BenchmarkSupplyPolicyEvaluate` (fully verified candidate) | 537.1 | 136 B | 4 | — |
| `BenchmarkArtifactHash` (10 MiB, SHA-256 stream) | 5,774,885 | 33,504 B | 11 | 1,815.75 MB/s |
| `BenchmarkPlanDigest` (immutable plan + digest) | 56,746 | 25,646 B | 474 | — |
| `BenchmarkNPMGraphParse` (200-dependency lock v3) | 1,055,205 | 605,896 B | 7,093 | 42.72 MB/s |

## Policy latency percentiles

Test samples 200 batches × 1,000 evaluations (clock-resolvable batches), so each value is the
per-evaluation cost derived from a measured batch:

| p50 | p95 | p99 | mean |
| --- | --- | --- | --- |
| 527 ns | 1.43 µs | 1.59 µs | 552 ns |

The earlier 2,000×100 sampling produced `0s` at p50/p95 because the Windows monotonic clock could
not resolve individual sub-microsecond samples; the batch size was increased rather than reporting
zeros.

## Interpretation

- Policy evaluation is not a bottleneck; even 5,000-package graphs at ~1 µs/decision cost ~5 ms.
- Artifact hashing is I/O/CPU bound and streams (no full buffering); 1.8 GB/s is above typical
  registry download rates.
- Plan creation is dominated by canonical JSON + SHA-256 over the graph; 25 KB/plan is acceptable
  for evidence files and is written once per install.
- Lockfile parsing allocates ~3 KB per dependency; bounds cap the worst case at 5,000 nodes.

## Not measured

- Live registry latency/cache hit ratio under real network conditions (no stress traffic was sent to
  public registries).
- Concurrent metadata retrieval throughput (retrieval is sequential per plan).
- Peak RSS during a 5,000-node plan (only per-op allocations are measured).
