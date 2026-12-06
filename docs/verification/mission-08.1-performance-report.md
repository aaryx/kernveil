# Mission 08.1 Performance Benchmark & Latency Analysis (`M081-020`)

**Environment:** AMD Ryzen 5 5600H (12 threads), Go `go1.27.4` (`CGO_ENABLED=0`), `windows/amd64` + WSL2 `linux/amd64` (`6.6.87.2-microsoft-standard-WSL2`).

---

## 1. CLI Cold-Start Latency & Artifact Sizes

| Binary Target (`-trimpath`) | File Size | Cold-Start (`version --json`, 20–50 runs) | Notes |
|---|---|---|---|
| `kernveil` (`windows/amd64`) | `30,743,040` B (`29.3 MiB`) | `min=15.74ms`, `p50=16.41ms`, `p95=21.34ms`, `mean=18.33ms` | Direct Windows PE process creation (`20` runs) |
| `kernveil` (`linux/amd64`, native ext4 inside WSL2) | `30,470,633` B (`29.1 MiB`) | `mean=11.00ms` (`550.0ms` / `50` calls) | Native Linux ELF startup inside WSL2 |
| `kernveil` (`linux/amd64`, cross-VM `wsl -d docker-desktop`) | `30,470,633` B (`29.1 MiB`) | `min=168.83ms`, `p50=183.58ms`, `p95=226.83ms`, `mean=190.18ms` | Includes `~179ms` Windows->WSL2 VM boundary spawn overhead |
| `kernveil` (`linux/arm64` / `darwin/amd64` / `darwin/arm64`) | `28.3 MB` / `31.0 MB` / `29.2 MB` | **NOT RUN** (cross-built only) | Runtime execution not benchmarked locally |

---

## 2. Go Microbenchmarks (`-bench=. -benchmem`)

| Package | Benchmark | Iterations | Latency (`ns/op`) | Throughput | Allocations / op |
|---|---|---:|---:|---|---|
| `tests/integration` | `BenchmarkCatalogLookup-12` | `32,729,028` | `41.84 ns/op` | ~23.9M/s | `0 B/op`, `0 allocs/op` |
| `tests/integration` | `BenchmarkPolicyEvaluate-12` | `2,502,142` | `446.3 ns/op` | ~2.24M/s | `160 B/op`, `5 allocs/op` |
| `internal/policy` | `BenchmarkPolicyEvaluate-12` | `479,202` | `2,440 ns/op` | ~410K/s | `256 B/op`, `7 allocs/op` |
| `tests/integration` | `BenchmarkSchemaValidate-12` | `498,601` | `2,765 ns/op` | ~361K/s | `1,091 B/op`, `19 allocs/op` |
| `tests/integration` | `BenchmarkParseMessage-12` | `262,718` | `3,936 ns/op` | ~254K/s | `2,024 B/op`, `47 allocs/op` |
| `internal/protocol` | `BenchmarkParseMessage-12` | `288,662` | `5,156 ns/op` | ~194K/s | `2,051 B/op`, `48 allocs/op` |
| `tests/integration` | `BenchmarkFingerprintCompute-12` | `61,644` | `19,244 ns/op` | ~52K/s | `6,920 B/op`, `171 allocs/op` |
| `tests/integration` | `BenchmarkTrustEvaluate-12` | `37,219` | `31,054 ns/op` | ~32.2K/s | `288 B/op`, `2 allocs/op` |
| `internal/sandbox` | `BenchmarkProfileDecodeValidateDigest-12` | `28,746` | `42,730 ns/op` | ~23.4K/s | `13,423 B/op`, `188 allocs/op` |
| `internal/supplypolicy` | `BenchmarkSupplyPolicyEvaluate-12` | `23,023` | `49,957 ns/op` | ~20.0K/s | `20,145 B/op`, `328 allocs/op` |
| `internal/typosquat` | `BenchmarkEvaluate-12` | `20,574` | `63,510 ns/op` | ~15.7K/s | `48,172 B/op`, `615 allocs/op` |
| `internal/installplan` | `BenchmarkPlanDigest-12` | `16,564` | `73,733 ns/op` | ~13.6K/s | `25,799 B/op`, `475 allocs/op` |
| `internal/supplychain` | `BenchmarkSupplyChainEval-12` | `3,901` | `272,078 ns/op` | ~3.67K/s | `21,654 B/op`, `210 allocs/op` |
| `internal/authorization` | `BenchmarkCapabilityIssueAndVerify-12` | `2,275` | `525,987 ns/op` | ~1.90K/s | `39,147 B/op`, `800 allocs/op` |
| `internal/authorization` | `BenchmarkSessionVerify-12` | `1,964` | `747,509 ns/op` | ~1.34K/s | `16,691 B/op`, `202 allocs/op` |
| `internal/depgraph` | `BenchmarkNPMGraphParse-12` | `996` | `1,183,567 ns/op` | `38.09 MB/s` | `607,230 B/op`, `7,106 allocs/op` |
| `tests/integration` | `BenchmarkAuditAppendDurable-12` | `937` | `1,197,697 ns/op` | ~835/s | `7,861 B/op`, `181 allocs/op` |
| `internal/audit` | `BenchmarkAuditAppend-12` | `418` | `2,718,202 ns/op` | ~368/s | `8,060 B/op`, `185 allocs/op` |
| `tests/integration` | `BenchmarkGatewayEndToEnd-12` | `397` | `2,628,363 ns/op` | ~380/s | `38,017 B/op`, `771 allocs/op` |
| `tests/integration` | `BenchmarkGatewayMediatedToolCall-12` | `322` | `3,296,975 ns/op` | ~303/s | `31,123 B/op`, `657 allocs/op` |
| `internal/provenance` | `BenchmarkSigstoreVerifyRooted-12` | `463` | `5,188,925 ns/op` | ~193/s | `595,862 B/op`, `4,929 allocs/op` |
| `internal/artifact` | `BenchmarkArtifactHash-12` | `205` | `5,479,010 ns/op` | `1,913.81 MB/s` | `33,504 B/op`, `11 allocs/op` |
| `internal/sandbox` | `BenchmarkConfinedLaunch-12` (WSL2 `linux/amd64`, idle) | `56` | `37,061,179 ns/op` (`37.1ms`) | ~27/s | `1,693,693 B/op`, `21,421 allocs/op` |
| `internal/snapshot` | `BenchmarkSnapshotCreate100-12` | `15` | `67,318,640 ns/op` (`67.3ms`) | — | `5.04 MB/op`, `26,469 allocs/op` |
| `internal/snapshot` | `BenchmarkSnapshotCreate1000-12` | `2` | `597,712,450 ns/op` (`598ms`) | — | `49.1 MB/op`, `245,588 allocs/op` |
| `internal/audit` | `BenchmarkAuditVerify10000Records-12` | `6` | `187,271,017 ns/op` (`187.3ms`) | ~53.4K rec/s | `79.26 MB/op`, `1,781,627 allocs/op` |
| `internal/snapshot` | `BenchmarkSnapshotCreate10000-12` | `1` | `6,858,762,000 ns/op` (`6.86s`) | — | `481 MB/op`, `2,433,594 allocs/op` |

---

## 3. Reconciling `CONFINED` Launch Latency (`37ms` vs `55ms` vs `175ms`)

1. **Uncontended Linux Kernel Baseline (`37.1 ms/op` in `BenchmarkConfinedLaunch`, `41 ms` mean in `200`-launch endurance):** Reflects the true per-launch cost of namespace creation (`CLONE_NEWUSER|NEWPID|NEWNS|NEWNET|NEWIPC|NEWUTS`), Landlock ABI 3 ruleset creation + `restrict_self`, seccomp-BPF installation, `RLIMIT_*`, `/proc/<pid>` supervisor attestation, and durable pre/post-dispatch audit logging on an idle WSL2 VM.
2. **Mission 08 500-Launch Warm Mean (`55 ms`):** Reflects warm page-cache and minor host background load on `500` consecutive launches.
3. **Host CPU Contention Measurement (`175 ms` mean in `1,000`-launch endurance / `219 ms/op` in contended benchmark):** When executed simultaneously alongside parallel Windows `BenchmarkAuditVerify10000Records` + `BenchmarkSnapshotCreate10000`, shared host vCPU scheduling and Hyper-V VM time-slicing increased `p95` from `52ms` to `402ms` (`1,000/1,000` still completed with `0` timeouts and `0` leftover child processes).
4. **Takeaway:** Pure mediation in `GATEWAY` mode adds ~`2.6–3.3ms` (`~303–380` roundtrips/s bounded primarily by durable SHA-256 chained audit writes), offline Sigstore rooted verification adds ~`5.2ms`, and kernel `CONFINED` isolation adds ~`37–41ms` uncontended per spawned command.
