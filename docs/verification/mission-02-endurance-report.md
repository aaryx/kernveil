# Mission 02 — Endurance Report

Command:

```
KERNVEIL_ENDURANCE=1 KERNVEIL_ENDURANCE_OPS=10000 \
  go test -count=1 -run TestMission02Endurance -v ./tests/integration
```

## Result

| Metric | Value |
| --- | --- |
| Operations | 10,000 policy evaluations |
| Expected allow | 5,000 |
| Expected deny | 5,000 |
| Observed allow | 5,000 |
| Observed deny | 5,000 |
| Incorrect allow | 0 |
| Incorrect deny | 0 |
| Unexpected failures | 0 |
| Workers | 8 |
| Elapsed | 1.3742 ms |
| Goroutines before/after | 2 / 2 |
| Race detector | PASS (whole suite `-race`) |

Workload alternates a fully verified candidate (allow) with a candidate whose verified digest does
not match its declared digests (deny), exercising the digest, metadata, age, graph and provenance
paths on every iteration. Decisions were compared per iteration; any drift would have been counted as
an incorrect decision.

The concurrent determinism test (`TestMission02ConcurrentDeterminism`, 16 goroutines × 50
evaluations) additionally requires identical `Allowed` and `PrimaryReason` across all evaluations of
the same evidence.

## Scope limitation

This endurance workload exercises the **policy engine**, not live registry retrieval, artifact
downloads, cache expiration, or installer dispatch. There is no 10,000-operation mediated-install
endurance run, and therefore this report does **not** support a claim of "zero unauthorized
installations" at scale. The installer's non-dispatch guarantees are covered by the denial-matrix
and mutation tests instead.
