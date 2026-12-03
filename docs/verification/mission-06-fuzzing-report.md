# Mission 06 Fuzzing Report

**Mission Version:** `0.6.0-mission06`
**Campaign Scope:** All **32 Go native `Fuzz*` targets** across security parsers, cryptographic decoders, schema/policy validators, path safety, lockfile parsers, bundle verifiers, and typosquat detectors.
**Command Executed (Windows `amd64`, Go 12 workers, `-fuzztime=2s` per target):**
```powershell
powershell -NoProfile -File scripts\dev\go.ps1 test "-run=^$" "-fuzz=^<target>$" "-fuzztime=2s" <package>
```
**Observed Outcome:** `32 / 32` passed (`ALL_32_FUZZ_TARGETS_PASSED`, exit code `0`, `0` panics, `0` crashes, `0` invariant violations).

## 1. Full 32-Target Execution Matrix

| # | Package | Fuzz Target | Executions | Rate (`/sec`) | New Corpus | Total Corpus | Elapsed | Verdict |
|---|---|---|---|---|---|---|---|---|
| 1 | `internal/approval` | `FuzzDecodeRequest` | 128,683 | 42,889 | 43 | 253 | 5.002s | PASS |
| 2 | `internal/artifact` | `FuzzParseDigest` | 128,667 | 60,302 | 11 | 255 | 3.806s | PASS |
| 3 | `internal/artifact` | `FuzzVerifyReader` | 116,861 | 52,557 | 3 | 214 | 3.727s | PASS |
| 4 | `internal/audit` | `FuzzAuditVerifyLine` | 36 | 12 | 0 | 1 | 3.793s | PASS |
| 5 | `internal/audit` | `FuzzDecodeRecord` | 121,474 | 40,489 | 8 | 347 | 5.794s | PASS |
| 6 | `internal/capabilitytoken` | `FuzzDecodeCapabilityToken` | 52,048 | 17,347 | 116 | 140 | 4.023s | PASS |
| 7 | `internal/capabilitytoken` | `FuzzComputeActionDigest` | 31,336 | 10,444 | 9 | 113 | 4.276s | PASS |
| 8 | `internal/checkpoint` | `FuzzDecodeCheckpoint` | 103,298 | 34,428 | 44 | 273 | 4.737s | PASS |
| 9 | `internal/config` | `FuzzParseBytes` | 90,670 | 30,221 | 6 | 285 | 4.799s | PASS |
| 10 | `internal/depgraph` | `FuzzParseNPMLockfile` | 112,127 | 37,370 | 25 | 235 | 4.896s | PASS |
| 11 | `internal/depgraph` | `FuzzParsePythonRequirements` | 50,679 | 16,857 | 13 | 257 | 5.235s | PASS |
| 12 | `internal/evidence` | `FuzzDecodeEvidenceManifest` | 100,197 | 33,397 | 22 | 344 | 5.224s | PASS |
| 13 | `internal/fingerprint` | `FuzzComputeDeterministic` | 204,089 | 97,353 | 12 | 453 | 5.836s | PASS |
| 14 | `internal/identity` | `FuzzDecodeSessionIdentity` | 96,341 | 32,111 | 16 | 270 | 4.768s | PASS |
| 15 | `internal/installplan` | `FuzzDecodePlan` | 59,010 | 19,667 | 10 | 235 | 4.671s | PASS |
| 16 | `internal/keyring` | `FuzzDecodeAndVerifySignature` | 126,758 | 53,397 | 3 | 23 | 3.163s | PASS |
| 17 | `internal/pkgid` | `FuzzParsePackageIdentity` | 103,980 | 49,398 | 7 | 355 | 5.073s | PASS |
| 18 | `internal/policy` | `FuzzPolicyTrustNeverAllowsUntrusted` | 205,708 | 98,709 | 3 | 192 | 3.647s | PASS |
| 19 | `internal/policy` | `FuzzPolicyEvaluate` | 221,611 | 107,519 | 0 | 97 | 3.225s | PASS |
| 20 | `internal/protocol` | `FuzzParseMessage` | 61,806 | 20,504 | 2 | 304 | 5.337s | PASS |
| 21 | `internal/provenance` | `FuzzVerifyBundle` | 127,110 | 56,227 | 112 | 115 | 3.086s | PASS |
| 22 | `internal/provenance` | `FuzzVerifyEnvelope` | 72,088 | 24,027 | 7 | 297 | 5.636s | PASS |
| 23 | `internal/recovery` | `FuzzDecodeRecoveryPlan` | 88,927 | 29,633 | 13 | 353 | 5.205s | PASS |
| 24 | `internal/registry` | `FuzzNormalizePackageName` | 44,467 | 21,142 | 1 | 291 | 3.984s | PASS |
| 25 | `internal/runtimeexec` | `FuzzSpecValidate` | 94,861 | 31,612 | 15 | 143 | 4.634s | PASS |
| 26 | `internal/sandbox` | `FuzzProfileDecode` | 134,499 | 44,831 | 14 | 434 | 5.570s | PASS |
| 27 | `internal/sandbox` | `FuzzValidateHostContext` | 86,184 | 28,723 | 31 | 280 | 5.185s | PASS |
| 28 | `internal/sandbox` | `FuzzDecodeSessionRecord` | 175,255 | 83,068 | 21 | 382 | 4.810s | PASS |
| 29 | `internal/schema` | `FuzzValidateNeverPanics` | 131,801 | 43,930 | 9 | 464 | 6.665s | PASS |
| 30 | `internal/supplypolicy` | `FuzzParsePolicy` | 37,233 | 12,409 | 2 | 256 | 4.955s | PASS |
| 31 | `internal/tooltrust` | `FuzzTrustRecordDecoding` | 1,827 | 609 | 2 | 99 | 4.196s | PASS |
| 32 | `internal/typosquat` | `FuzzEvaluate` | 24,114 | 8,036 | 76 | 80 | 3.611s | PASS |

## 2. CI Regression Integration
- `.github/workflows/ci.yml` continuously executes short seed/fuzz regression across parser and verification entrypoints, including Mission 06 additions `FuzzVerifyBundle` (`internal/provenance`) and `FuzzEvaluate` (`internal/typosquat`).
- `go test ./...` runs all fuzz seed corpora on every commit as unit tests (`Fuzz*` subtests) in addition to dedicated scheduled/CI `-fuzztime` runs.
