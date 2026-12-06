# KERNVEIL Mission 09.1 — Bounded Fuzzing Report (`Task 19`)

**Execution Window:** Post final Mission 09.1 code edits (`task-7861`), Go `1.27.4`, `windows/amd64` (plus Linux kernel seed corpora verified in `verify-linux.ps1` `task-7857`).  
**Result:** **`36 / 36` fuzz targets PASS** (`-fuzztime=3s` each; `FUZZ_ALL_36_PASS=36`, **`4,167,838` total fuzz executions**, `0` crashes, `0` panics).

| # | Package | Fuzz Target | Execs (`3s`) | Interesting Corpus (`total`) | Status |
|---:|---|---|---:|---:|---|
| 1 | `internal/approval` | `FuzzDecodeRequest` | `95,961` | `265` | **PASS** |
| 2 | `internal/artifact` | `FuzzParseDigest` | `77,864` | `203` | **PASS** |
| 3 | `internal/artifact` | `FuzzVerifyReader` | `130,229` | `181` | **PASS** |
| 4 | `internal/audit` | `FuzzAuditVerifyLine` | `24` | `1` | **PASS** |
| 5 | `internal/audit` | `FuzzDecodeRecord` | `135,006` | `210` | **PASS** |
| 6 | `internal/buildinfo` | `FuzzParseVersion` | `454,694` | `226` | **PASS** |
| 7 | `internal/capabilitytoken` | `FuzzDecodeCapabilityToken` | `161,519` | `339` | **PASS** |
| 8 | `internal/capabilitytoken` | `FuzzComputeActionDigest` | `12,551` | `123` | **PASS** |
| 9 | `internal/checkpoint` | `FuzzDecodeCheckpoint` | `176,166` | `405` | **PASS** |
| 10 | `internal/config` | `FuzzParseBytes` | `90,101` | `255` | **PASS** |
| 11 | `internal/depgraph` | `FuzzParseNPMLockfile` | `57,686` | `242` | **PASS** |
| 12 | `internal/depgraph` | `FuzzParsePythonRequirements` | `84,259` | `218` | **PASS** |
| 13 | `internal/evidence` | `FuzzDecodeEvidenceManifest` | `132,947` | `355` | **PASS** |
| 14 | `internal/fingerprint` | `FuzzComputeDeterministic` | `227,584` | `330` | **PASS** |
| 15 | `internal/identity` | `FuzzDecodeSessionIdentity` | `158,509` | `295` | **PASS** |
| 16 | `internal/installplan` | `FuzzDecodePlan` | `91,089` | `237` | **PASS** |
| 17 | `internal/keyring` | `FuzzDecodeAndVerifySignature` | `156,466` | `17` | **PASS** |
| 18 | `internal/netguard` | `FuzzValidateIP` | `168,389` | `62` | **PASS** |
| 19 | `internal/pkgid` | `FuzzParsePackageIdentity` | `93,252` | `244` | **PASS** |
| 20 | `internal/policy` | `FuzzPolicyTrustNeverAllowsUntrusted` | `138,373` | `127` | **PASS** |
| 21 | `internal/policy` | `FuzzPolicyEvaluate` | `258,232` | `105` | **PASS** |
| 22 | `internal/protocol` | `FuzzParseMessage` | `94,655` | `212` | **PASS** |
| 23 | `internal/provenance` | `FuzzVerifyBundle` | `11,864` | `323` | **PASS** |
| 24 | `internal/provenance` | `FuzzVerifyEnvelope` | `23,656` | `141` | **PASS** |
| 25 | `internal/provenance` | `FuzzVerifySigstoreRooted` | `16,576` | `251` | **PASS** |
| 26 | `internal/recovery` | `FuzzDecodeRecoveryPlan` | `73,975` | `389` | **PASS** |
| 27 | `internal/registry` | `FuzzNormalizePackageName` | `27,214` | `147` | **PASS** |
| 28 | `internal/release` | `FuzzParseChecksums` | `330,957` | `162` | **PASS** |
| 29 | `internal/runtimeexec` | `FuzzSpecValidate` | `205,674` | `170` | **PASS** |
| 30 | `internal/sandbox` | `FuzzProfileDecode` | `126,849` | `461` | **PASS** |
| 31 | `internal/sandbox` | `FuzzValidateHostContext` | `79,904` | `248` | **PASS** |
| 32 | `internal/sandbox` | `FuzzDecodeSessionRecord` | `207,038` | `330` | **PASS** |
| 33 | `internal/schema` | `FuzzValidateNeverPanics` | `100,721` | `265` | **PASS** |
| 34 | `internal/supplypolicy` | `FuzzParsePolicy` | `34,371` | `173` | **PASS** |
| 35 | `internal/tooltrust` | `FuzzTrustRecordDecoding` | `937` | `24` | **PASS** |
| 36 | `internal/typosquat` | `FuzzEvaluate` | `9,089` | `176` | **PASS** |

*Note:* CI additionally runs 23 targets for `10s` per push/PR on `ubuntu-latest` ([.github/workflows/ci.yml](../../.github/workflows/ci.yml)). Continuous multi-hour cluster fuzzing (e.g. OSS-Fuzz) is not active pre-1.0.
