# Mission 01 Endurance and Concurrency Report

Workload: `tests/integration/mission01_endurance_test.go` (opt-in via `KERNVEIL_ENDURANCE=1`).
Platform: Windows AMD64, `go1.27.4`, durable audit with `fsync` per record.

## 1. Workload composition (per 100 operations)

| Operation class | Count | Expected outcome |
| --- | --- | --- |
| Trusted `echo` call (`require_trust: true`, schema `{text:string}`) | 60 | allowed, 1 upstream call each |
| Explicitly denied `danger` call | 15 | `-32003`, 0 upstream |
| Schema-invalid `echo` (`{"text":123}`) | 10 | `-32602`, 0 upstream |
| Unsupported capability (`resources/list`) | 7 | `-32601`, 0 upstream |
| `tools/list` catalog refresh | 8 | catalog generation advances |

## 2. 10,000-operation run

```
ENDURANCE total=10000 allowed=6000 upstream=6000 denials=1500
          schema_rejects=1000 capability_rejects=700 refreshes=800 unexpected=0
          audit_records=16001 elapsed=21.51s goroutines_before=2 goroutines_after=3
PASS
```

Interpretation:

- **0 unauthorized dispatch.** Upstream call count equals allowed-call count exactly; denied,
  schema-rejected, and capability-rejected operations never reached the synthetic upstream.
- **0 unexpected responses.**
- **16,001 audit records**, hash chain verified valid after shutdown (`audit.VerifyFile`).
- **No goroutine growth** attributable to the session (2 → 3, the extra being the test's own
  post-shutdown runtime).

## 3. Race-detector run (2,000 operations)

```
ENDURANCE total=2000 allowed=1200 upstream=1200 denials=300 schema_rejects=200
          capability_rejects=140 refreshes=160 unexpected=0
          audit_records=3201 elapsed=8.40s goroutines_before=2 goroutines_after=3
PASS (-race)
```

No data races reported. The full package suite also passes under `-race`.

## 4. Throughput (for orientation, not a benchmark claim)

10,000 mixed operations in 21.51s ≈ **465 ops/s**; since 6,000 of them were mediated calls with a
durable `fsync` audit record each, mediated-call throughput ≈ **279/s**. Mission 00.1's 773.92
req/s figure came from a 1,000-call synthetic loop with a different workload and audit mix and is
**not directly comparable**; see `mission-01-performance-report.md`.

## 5. What this run does not prove

- It does not prove absence of concurrency defects; it exercises one interleaving per operation on
  a single client goroutine plus the gateway's two reader goroutines.
- Cancellation and upstream-failure interleavings are covered by dedicated integration/adversarial
  tests, not by this loop.
- Stop-the-world pauses (GC) are not measured; see the latency percentiles (p99 ≈ 7.3 ms against
  p50 ≈ 2.5 ms) for the observed tail.

## 6. Reproduction

```
KERNVEIL_ENDURANCE=1 powershell -NoProfile -File scripts/dev/go.ps1 test -count=1 \
  -run TestMission01_Endurance -v -timeout 600s ./tests/integration

KERNVEIL_ENDURANCE=1 KERNVEIL_ENDURANCE_OPS=2000 powershell -NoProfile -File scripts/dev/go.ps1 \
  test -count=1 -race -run TestMission01_Endurance -v ./tests/integration
```
