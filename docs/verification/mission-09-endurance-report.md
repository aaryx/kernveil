# Mission 09 Long-Duration Endurance, Demo & CLI Ergonomics Report (`Tasks 25–27`)

**Harnesses:** [endurance_m081_test.go](file:///d:/Project/KERNVEIL/tests/integration/endurance_m081_test.go) (`KERNVEIL_LONG_ENDURANCE=1`), [endurance_bench_test.go](file:///d:/Project/KERNVEIL/internal/authorization/endurance_bench_test.go), [endurance_test.go](file:///d:/Project/KERNVEIL/internal/recovery/endurance_test.go), [linux_enforcement_test.go](file:///d:/Project/KERNVEIL/internal/sandbox/linux_enforcement_test.go), and [demo.ps1](file:///d:/Project/KERNVEIL/examples/demo/demo.ps1).  
**Hardware:** AMD Ryzen 5 5600H (12 threads), Go `go1.27.4` (`CGO_ENABLED=0`), `windows/amd64` + WSL2 `linux/amd64` (`6.6.87.2-microsoft-standard-WSL2`).

---

## 1. Endurance Workload Summary (`0` Failures, `0` Unauthorized Dispatches, `0` Leaks)

| Workload | Iterations | Elapsed | Throughput / Rate | Latency Percentiles (`p50 / p95 / p99 / max`) | Integrity & Stability Result |
|---|---:|---:|---|---|---|
| **Policy Engine Evaluation** (`allow` + `deny` `.env` mix) | `1,000,000` | `753ms` | `1,328,814 ops/sec` | Sub-microsecond (`~465–830 ns/op` in microbench) | `0` deny bypasses (`100%` deterministic) |
| **Durable Audit Append & Full Chain Verify** (Windows NTFS) | `100,000` | `3m7.974s` append + `3.616s` verify | `532 appends/s` / `27,655 verified/s` | Synchronous file-lock + fsync dominated | `audit.VerifyFile` `Valid=true`, `100,000` records, `67,555,715` B (`675 B/record`) |
| **Mediated MCP Gateway End-to-End** (`tools/call` + audit) | `10,000` | `30.629s` | `326 ops/sec` | `p50=2.654ms` / `p95=5.621ms` / `p99=6.830ms` / `max=9.433ms` | `19,800` gateway audit records (`13,404,459` B) verified `Valid=true` |
| **Authorization Decisions** (`AuthorizeAction` + revocations) | `10,000` | `19.83s` | `504 decisions/sec` | `p50=1.009ms` / `p95=11.911ms` / `p99=13.881ms` | `unauthorized=0` |
| **Offline Rooted Sigstore Verification** (`sigstore-go@v1.4.1`) | `200` | `1.383s` | `144.6 ops/sec` | `p50=6.524ms` / `p95=10.065ms` / `p99=11.961ms` / `max=22.106ms` | `200 / 200` verified against TUF root |
| **Workspace Snapshot & Bounded Recovery Cycles** (`os.OpenRoot`) | `100` | `9.96s` | `10.0 cycles/sec` | `~99.6ms` mean per cycle | `100 / 100` recovery cycles PASS |
| **WSL2 Confined Process Launches** (`KERNVEIL_ENDURANCE_N=500`) | `500` | `33.08s` | `15.1 launches/sec` | `mean=66ms` / `p50=64ms` / `p95=101ms` / `p99=116ms` / `max=176ms` | `500 / 500` confined + `/proc` attested, `Leftover=0` |

---

## 2. Memory, GC & Goroutine Stability (`TestM081_LongDurationEndurance`)

Measured immediately before and after `runtime.GC()` following the full `1M` policy + `100k` audit + `10k` gateway + `200` Sigstore endurance run:
- **Goroutines:** `goroutines_before=2` -> `goroutines_after=2` (`+0` leaked goroutines).
- **Go Heap (`runtime.MemStats`):** `heap_alloc_before=1,396 KiB` -> `heap_alloc_after=1,991 KiB` (`+595 KiB` retained across `1,356` GCs), `heap_inuse_after=3,928 KiB`.

---

## 3. Live Demo & CLI Ergonomics Findings (`Tasks 26–27`)

- **Windows Offline Demo ([examples/demo/demo.ps1](file:///d:/Project/KERNVEIL/examples/demo/demo.ps1)):** **PASS (`DEMO COMPLETED SUCCESSFULLY (offline)`)** across `version --json`, `doctor --json`, `init`, `policy validate`, non-executing `tools list` with deterministic SHA-256 fingerprints, and rooted Sigstore bundle verification (`v0.7.0-rc.1_SHA256SUMS.sigstore.json`).
- **Linux `examples/demo/demo.sh` (`WSL2 docker-desktop`):** **NOT EXECUTED directly** because `demo.sh` invokes `go build`, and the minimal `docker-desktop` distro does not install a `go` toolchain (`sh: go: not found`); all underlying subcommands run identically using cross-compiled `./.artifacts/linux-bin/kernveil`.
- **Pilot Onboarding (`examples/pilot/`):** `kernveil.pilot.json` validated (`"valid": true`), `mockmcp` proxy roundtrip allowed `fs_read` and default-denied `shell_exec` (`-32003`), emitting `4` hash-chained audit records (`Valid=true`), timed across 8 steps in `1,945.9ms`.
- **CLI Help & Ergonomics Check:** Top-level `kernveil --help` and leaf flag help (`proxy --help`, `sandbox doctor --help`, `provenance verify --help`, `install apply --help`, `audit verify --help`) print full flag tables cleanly (`exit 2`), while subcommand-group routing without a leaf (`kernveil sandbox --help`) prints `error: unknown sandbox subcommand "--help"` (`exit 2`, documented honestly as a minor UX paper cut for future CLI polish).
