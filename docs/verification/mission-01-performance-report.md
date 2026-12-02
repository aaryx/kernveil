# Mission 01 Performance Report

Platform: Windows AMD64, `go1.27.4`, 12 logical CPUs, workspace-local toolchain.
Commands: `test -run '^$' -bench=. -benchtime=300x -benchmem ./tests/integration`.
All numbers are from this host; they are not portable guarantees.

## 1. Component benchmarks

| Benchmark | ns/op | B/op | allocs/op | Notes |
| --- | --- | --- | --- | --- |
| `BenchmarkParseMessage` | 3,165 | 2,039 | 47 | 1 MiB bound, depth 32, strict validation |
| `BenchmarkFingerprintCompute` | 15,061 | 6,911 | 171 | canonical payload + SHA-256 |
| `BenchmarkSchemaValidate` | 2,301 | 1,088 | 19 | compiled schema, 2-field args |
| `BenchmarkPolicyEvaluate` | 488 | 166 | 5 | 2 rules, trust + contains constraints |
| `BenchmarkCatalogLookup` | 37 | 0 | 0 | immutable snapshot, no allocation |
| `BenchmarkTrustEvaluate` | 25,620 | 288 | 2 | includes mtime/size stat + digest check |
| `BenchmarkAuditAppendDurable` | 1,134,172 | 5,826 | 141 | **`fsync` per record** |
| `BenchmarkGatewayEndToEnd` | 2,563,942 | 35,908 | 695 | full mediation incl. durable audit |
| `BenchmarkGatewayMediatedToolCall` (pre-existing) | 2,384,298 | 28,943 | 580 | same order of magnitude |

Analysis:

- The **durable audit write dominates** end-to-end latency (≈1.13 ms of ≈2.5 ms), as intended:
  evidence precedes dispatch.
- Catalog lookup is allocation-free (0 B/op) thanks to immutable snapshot + index reuse.
- Trust evaluation is dominated by the filesystem stat used for out-of-band revocation reload; it
  is ~25 µs, well below an audit `fsync`.
- Policy evaluation is sub-microsecond, so policy complexity is not the bottleneck at realistic
  rule counts.

## 2. End-to-end latency distribution

`KERNVEIL_PERF=1`, 1,000 sequential mediated `tools/call` operations through the real gateway with
the durable audit journal:

```
LATENCY samples=1000 p50=2.5178ms p95=3.5425ms p99=7.2583ms max=59.9944ms mean=2.541656ms
        upstream_calls=1000
```

Percentiles are computed from individual observations (sorted per-request durations), not from the
mean. The p99/max tail is consistent with Windows filesystem flush and scheduling jitter, not with
a queueing effect: the mean is within 1% of p50.

## 3. Comparison with Mission 00.1

| Metric | Mission 00.1 | Mission 01 | Comparable? |
| --- | --- | --- | --- |
| Throughput | 773.92 req/s (1,000-call loop) | ≈465 ops/s mixed; ≈279 mediated calls/s | **No** — different workload, added checks, per-record `fsync` |
| Audit records | 1,000 | 16,001 (endurance) | No |
| Latency percentiles | not measured | p50/p95/p99 measured | n/a |

Mission 00.1 did not record latency percentiles, so no regression claim can be made from a direct
comparison. What *can* be said: Mission 01 adds catalog resolution, trust lookup, schema
validation, capability checks, and a larger audit record to every call, and still sustains
hundreds of durable mediated calls per second on this host.

## 4. Optimizations considered and rejected

| Candidate | Why rejected |
| --- | --- |
| Cache trust decisions per session | Would bypass out-of-band revocation and metadata-change invalidation. |
| Batch/async audit writes | Violates mandatory pre-dispatch durability. |
| Cache compiled schemas | Already done: schema compiled at catalog publish, validated per call. |
| Skip `stat` on trust store | Would miss in-session revocation; 25 µs is cheap insurance. |
| Reduce record size | Audit record is already minimized (keys + counts, not raw args). |

## 5. Reproduction

```
powershell -NoProfile -File scripts/dev/go.ps1 test -run '^$' -bench=. -benchtime=300x -benchmem ./tests/integration
KERNVEIL_PERF=1 powershell -NoProfile -File scripts/dev/go.ps1 test -count=1 -run TestMission01_LatencyDistribution -v ./tests/integration
```

## 6. Caveats

- `-benchtime=300x` is a short run chosen for reproducibility in this mission's time budget; it is
  sufficient for order-of-magnitude comparison, not for micro-regression tracking.
- Filesystem caching state was not controlled; absolute `fsync` numbers vary on Windows.
- No pprof profile was captured, so allocation hotspots are inferred from `-benchmem`, not proven by
  a CPU profile.
