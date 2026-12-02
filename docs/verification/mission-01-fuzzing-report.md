# Mission 01 Fuzzing Report

Platform: Windows AMD64, `go1.27.4`. Command pattern:

```
powershell -NoProfile -File scripts/dev/go.ps1 test -run '^$' -fuzz=<Target> -fuzztime=<T> <pkg>
```

Raw log: `.tools/evidence/fuzz.log` (build artifact, not committed).

## 1. Campaign results

| Target | Package | Duration | Executions | Crashes |
| --- | --- | --- | --- | --- |
| `FuzzDecodeRecord` | audit | 20s | 308,527 | 0 |
| `FuzzAuditVerifyLine` | audit | 15s | **19** | 0 |
| `FuzzValidateNeverPanics` | schema | 20s | 417,850 | 0 |
| `FuzzComputeDeterministic` | fingerprint | 20s | 698,292 | 0 |
| `FuzzTrustRecordDecoding` | tooltrust | 20s | 7,203 | 0 |
| `FuzzPolicyTrustNeverAllowsUntrusted` | policy | 20s | 1,113,821 | 0 |
| `FuzzPolicyEvaluate` | policy | 15s | 1,585,899 | 0 |
| `FuzzParseMessage` | protocol | 20s | 116,277 | 0 |
| `FuzzParseBytes` | config | 15s | 145,282 | 0 |
| `FuzzNormalizePackageName` | registry | 10s | 166,451 | 0 |

Total ≈ **4.56M executions**, 0 crashes, 0 saved failing inputs.

## 2. Invariants asserted

| Target | Invariant |
| --- | --- |
| `FuzzDecodeRecord` | Decoding arbitrary bytes never panics; a decoded record either validates or is rejected explicitly. |
| `FuzzAuditVerifyLine` | Chain verification never panics and never reports `Valid` for tampered input. |
| `FuzzValidateNeverPanics` | Compile+validate of arbitrary schema/args never panics; work budget stays bounded. |
| `FuzzComputeDeterministic` | Same definition → same digest; accepted inputs never produce empty digests. |
| `FuzzTrustRecordDecoding` | Arbitrary record bytes never yield `TRUSTED` without a digest match. |
| `FuzzPolicyTrustNeverAllowsUntrusted` | For any rule/args/trust-state input, a `TRUSTED`-requiring allow never fires for non-`TRUSTED`. |
| `FuzzPolicyEvaluate` | Random context/args never panic and never allow when the default action is deny and no allow rule matches. |
| `FuzzParseMessage` | Arbitrary frames either parse into a well-formed envelope or are rejected; no panic, no unbounded allocation. |
| `FuzzParseBytes` | Arbitrary config bytes either load validly or fail; defaults never mask invalid values. |
| `FuzzNormalizePackageName` | Normalization is idempotent and never panics on hostile names. |

## 3. Phase K improvement, measured

Mission 00.1's audit fuzz target managed **22 iterations in its window** because each iteration
created a journal file. This mission extracted a pure `DecodeRecord`/`ValidateRecord` path and
fuzzed it separately:

| Path | Iterations | Ratio |
| --- | --- | --- |
| File-backed `FuzzAuditVerifyLine` | 19 | baseline (unchanged, retained deliberately) |
| Pure in-memory `FuzzDecodeRecord` | 308,527 | ≈ 16,000× more iterations |

The file-backed target is retained as a durability/integration fuzz signal; its low throughput is
inherent to filesystem work and is now documented rather than presented as parser coverage.

## 4. Reproducibility

- Targets are deterministic in seed when `-fuzztime` completes without failure.
- Any crash corpus is written to `$GOCACHE/fuzz/...`; none was produced.
- Fuzzing is sampling, not proof: zero crashes in ~4.56M executions does not establish absence of
  defects.
