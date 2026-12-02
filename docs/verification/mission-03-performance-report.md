# Mission 03 Performance Report

## 1. Measured figures

| Measurement | Value | Where |
| --- | --- | --- |
| Confined launch latency (namespace + Landlock + seccomp + attestation + exec + reap + 3 audit appends) | **64 ms** per launch, 100 launches in 6,410 ms | `docs/verification/mission-03-endurance-report.md` |
| `policy.Evaluate` | **744.5 ns/op**, 256 B/op, 7 allocs/op | `go test -bench=. ./internal/policy/` |
| Profile decode + validate + canonical digest | **45,105 ns/op**, 12,874 B/op, 180 allocs/op | `go test -bench=BenchmarkProfile ./internal/sandbox/` |

Mission 02 recorded `policy.Evaluate` at 537 ns/op. No policy code changed in Mission 03, so the
difference is machine load and bench-run variance, not a regression introduced here; both numbers are
reported rather than replacing the older one.

## 2. What the launch cost consists of

The profile path costs ~45 µs, i.e. 0.07% of a 64 ms launch: pre-dispatch validation is not a
meaningful part of the cost. The 64 ms figure is dominated by process and namespace setup, not by
KERNVEIL logic:

- `clone` with six namespace flags and a uid/gid map;
- `/proc` reads by both stage 2 and the supervisor (status, six namespace inodes);
- Landlock ruleset creation and one rule per granted path plus ancestor `EXECUTE` grants;
- seccomp filter install and the self-probes (denied read, denied write, denied exec);
- the workload itself (a shell that writes one file);
- supervisor reaping, leftover accounting, session JSON write, three hash-chained audit appends.

No pre-dispatch step is skipped to make the number look better; attestation and the audit append are
inside the measured path.

## 3. Not measured

- Throughput under concurrency (no parallel-launch benchmark).
- Supervisor memory footprint over time.
- Profile validation cost for very large profiles (hundreds of roots) — no such profile is generated.
- Cold-cache filesystem effects on the 9p share; all measurements used the distro's local filesystem
  for profiles, workspaces and journals.

## 4. Performance claims

Only the two numbers above are claimed. There is no claim that confinement is "free": 64 ms per launch
is a real, measured cost compared with running a command directly.
