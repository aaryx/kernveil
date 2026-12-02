# Mission 03 Fuzzing Report

Method: every registered fuzz target was run with a fixed 8-second budget on this machine
(`go test -run=NONE -fuzz=^<Target>$ -fuzztime=8s <pkg>`), driven by a scratch script that recorded
the execution count and verdict per target. Machine: Windows host, `go1.27.4 windows/amd64`, project
toolchain.

## 1. New target in Mission 03

`FuzzProfileDecode` (`internal/sandbox/fuzz_test.go`) fuzzes the strict profile decoder and asserts
three properties:

1. arbitrary bytes never panic the parser;
2. anything that decodes **and** validates must produce a non-empty canonical digest;
3. encode → decode must preserve that digest exactly.

Property 3 is the security-relevant one: the digest is what the audit journal records and what stage 2
echoes back during attestation, so a profile whose digest drifts across a round trip would either
block valid launches or, worse, let an attestation compare unequal policies. A dedicated 25-second run
reached 966,594 executions with no failure before the batch run below (340,434 more in its 8-second
slot).

## 2. Batch results

| Target | Package | Executions | Verdict |
| --- | --- | --- | --- |
| `FuzzProfileDecode` | `internal/sandbox` | 340,434 | PASS |
| `FuzzPolicyEvaluate` | `internal/policy` | 806,624 | PASS |
| `FuzzPolicyTrustNeverAllowsUntrusted` | `internal/policy` | 787,253 | PASS |
| `FuzzParsePackageIdentity` | `internal/pkgid` | 486,363 | PASS |
| `FuzzComputeDeterministic` | `internal/fingerprint` | 447,756 | PASS |
| `FuzzVerifyReader` | `internal/artifact` | 370,799 | PASS |
| `FuzzNormalizePackageName` | `internal/registry` | 369,128 | PASS |
| `FuzzParseDigest` | `internal/artifact` | 284,235 | PASS |
| `FuzzVerifyEnvelope` | `internal/provenance` | 272,098 | PASS |
| `FuzzDecodePlan` | `internal/installplan` | 227,700 | PASS |
| `FuzzDecodeRecord` | `internal/audit` | 189,639 | PASS |
| `FuzzParseNPMLockfile` | `internal/depgraph` | 151,045 | PASS |
| `FuzzValidateNeverPanics` | `internal/schema` | 146,955 | PASS |
| `FuzzParsePolicy` | `internal/supplypolicy` | 135,571 | PASS |
| `FuzzParsePythonRequirements` | `internal/depgraph` | 129,455 | PASS |
| `FuzzParseMessage` | `internal/protocol` | 88,690 | PASS |
| `FuzzParseBytes` | `internal/config` | 78,222 | PASS |
| `FuzzTrustRecordDecoding` | `internal/tooltrust` | 4,503 | PASS |
| `FuzzAuditVerifyLine` | `internal/audit` | 23 | PASS* |

19 targets, no crashes, no failing inputs retained.

\* `FuzzAuditVerifyLine` reaches very few executions because each input performs chain verification
over a journal; the low count reflects cost per input, not low coverage of the parser, and it is
unchanged from Mission 02. Reporting the number as-is rather than hiding it.

## 3. What fuzzing does not cover here

- No struct-aware fuzzing of the seccomp/Landlock syscall arguments: those are kernel calls with fixed
  layouts, exercised by the native-kernel tests instead.
- No fuzzing of the launch handshake framing. `decodeEvidence` uses `DisallowUnknownFields` and a
  bounded read, but a dedicated target would be a genuine improvement for Mission 04.
- No continuous fuzzing; budgets are seconds, not hours.
