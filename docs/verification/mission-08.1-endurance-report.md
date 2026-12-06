# Mission 08.1 Long-Duration Endurance Report (`M081-019`)

**Harness:** [endurance_m081_test.go](file:///d:/Project/KERNVEIL/tests/integration/endurance_m081_test.go) (`KERNVEIL_LONG_ENDURANCE=1`), [endurance_bench_test.go](file:///d:/Project/KERNVEIL/internal/authorization/endurance_bench_test.go), [endurance_test.go](file:///d:/Project/KERNVEIL/internal/recovery/endurance_test.go), and [linux_enforcement_test.go](file:///d:/Project/KERNVEIL/internal/sandbox/linux_enforcement_test.go).  
**Hardware:** AMD Ryzen 5 5600H (12 hardware threads), Go `go1.27.4` (`windows/amd64` + WSL2 `linux/amd64`).

---

## 1. Endurance Workload Summary (`0` Failures, `0` Unauthorized Dispatches, `0` Leaks)

| Workload | Iterations | Elapsed | Throughput / Rate | Latency Percentiles (`p50 / p95 / p99 / max`) | Integrity & Stability Result |
|---|---:|---:|---|---|---|
| **Policy Engine Evaluation** (`allow` + `deny` `.env` mix) | `1,000,000` | `632ms` | `1,582,809 ops/sec` | Sub-microsecond (`~446–2,440 ns/op` in bench) | `0` deny bypasses (`100%` deterministic) |
| **Durable Audit Append & Full Chain Verify** (Windows NTFS) | `100,000` | `3m18.199s` append + `2.46s` verify | `504 appends/s` / `40,650 verified/s` | Synchronous file-lock + append/flush dominated | `audit.VerifyFile` `Valid=true`, `100,000` records, `67,555,738` B (`675 B/record`) |
| **Mediated MCP Gateway End-to-End** (`tools/call` + audit) | `10,000` | `30.313s` | `330 ops/sec` | `p50=2.596ms` / `p95=5.392ms` / `p99=6.031ms` / `max=14.222ms` | `19,800` gateway audit records (`13,404,368` B) verified `Valid=true` |
| **Authorization Decisions** (`AuthorizeAction` + session/approval/revocation) | `10,000` | `15.11s` | `662 decisions/sec` | `p50=558.3µs` / `p95=8.917ms` / `p99=9.937ms` | `unauthorized=0` |
| **Offline Rooted Sigstore Verification** (`sigstore-go@v1.4.1` + `TrustRootStore`) | `200` | `1.022s` | `195.6 ops/sec` | `p50=5.006ms` / `p95=6.170ms` / `p99=6.875ms` / `max=17.817ms` | `200 / 200` verified against TUF root |
| **Workspace Snapshot & Bounded Recovery Cycles** (`os.OpenRoot`) | `100` | `7.97s` | `12.5 cycles/sec` | `~79.7ms` mean per full plan/approve/apply/verify cycle | `100 / 100` post-recovery state digest verified |
| **WSL2 Confined Process Launches** (uncontended `KERNVEIL_ENDURANCE_N=200`) | `200` | `8.18s` | `24.4 launches/sec` | `mean=41ms` / `p50=41ms` / `p95=52ms` / `p99=62ms` / `max=72ms` | `200 / 200` confined + `/proc` attested, `Leftover=0` |
| **WSL2 Confined Process Launches** (host CPU contention `KERNVEIL_ENDURANCE_N=1000`) | `1,000` | `175.39s` | `5.7 launches/sec` | `mean=175ms` / `p50=140ms` / `p95=402ms` / `p99=627ms` / `max=1.159s` | `1,000 / 1,000` confined + `/proc` attested, `Leftover=0` |

---

## 2. Memory, GC & Goroutine Stability (`TestM081_LongDurationEndurance`)

Measured immediately before starting the `1,000,000` policy + `100,000` audit + `10,000` MCP gateway + `200` Sigstore endurance sequence and after `runtime.GC()` upon completion:

- **Goroutines:** `goroutines_before=2` -> `goroutines_after=2` (`+0` leaked goroutines).
- **Go Heap (`runtime.MemStats`):** `heap_alloc_before=1,390 KiB` -> `heap_alloc_after=1,954 KiB` (`+564 KiB` live retained metadata across `1,328` GCs), `heap_inuse_after=3,464 KiB`.
- **Linear Storage Growth:** Each redacted JSONL v4 audit record averages **`675` bytes/record** (`100,000` records = `64.43 MiB`; `19,800` gateway records = `12.78 MiB`), verifying the `MaxBytes` rotation budget (`rotation_max_bytes`) keeps disk footprint predictable.
