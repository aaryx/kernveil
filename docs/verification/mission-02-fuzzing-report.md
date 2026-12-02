# Mission 02 — Fuzzing Report

Environment: Windows AMD64, workspace Go toolchain, 12 fuzz workers. Command pattern:
`go test -run '^$' -fuzz '^<target>$' -fuzztime=8s ./internal/<pkg>`.
Raw log: `.tools/evidence/mission02-fuzz.log`.

## New targets (Mission 02)

| Target | Package | Executions (8 s) | Crashes |
| --- | --- | --- | --- |
| `FuzzParsePackageIdentity` | `pkgid` | 350,165 | 0 |
| `FuzzParseDigest` | `artifact` | 289,407 | 0 |
| `FuzzVerifyReader` | `artifact` | 503,193 | 0 |
| `FuzzParseNPMLockfile` | `depgraph` | 128,369 | 0 |
| `FuzzParsePythonRequirements` | `depgraph` | 235,959 | 0 |
| `FuzzDecodePlan` | `installplan` | 118,421 | 0 |
| `FuzzParsePolicy` | `supplypolicy` | 322,696 | 0 |
| `FuzzVerifyEnvelope` | `provenance` | 123,017 | 0 |
| `FuzzNormalizePackageName` | `registry` (extended corpus/run) | 411,604 | 0 |
| **Total** | | **2,482,831** | **0** |

No failing input was written to `testdata/fuzz`; no crash corpus entries were produced. The ten
Mission 01 targets remain in the tree unchanged and were not re-run for this report (their Mission 01
evidence stands; the full unit suite still passes).

## Invariants checked (in addition to "does not panic")

- `installplan.Decode`: any accepted document has schema 1; `VerifyIntegrity` is total (returns an
  error or nil, never panics) and is always invoked.
- `supplypolicy.Parse`: an accepted policy always has a non-empty `policy_version`.
- `provenance.Verify`: every input yields a classified `Result`; the function never returns an
  unclassified error and `Verified=true` implies `StatusVerified`.
- `pkgid`/`depgraph`/`artifact`: bounds and classification errors, never partial success.

## Limitations

- Time-bounded sampling (8 s/target), not exhaustive. Millions of executions do not prove absence of
  defects.
- The fuzzers exercise parsers and evaluators, not a live registry or a real installer process.
- `FuzzNormalizePackageName` is a Mission 01 target that gained new seeds; its count is included in
  the total but it is not a new target.
