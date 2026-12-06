# Mission 08.1 Fuzzing & Static Security Analysis Report (`M081-016`, `M081-017`)

**Execution Environment:** Go `go1.27.4 windows/amd64` (`CGO_ENABLED=0`) in isolated `$env:TEMP` copy (preserving working tree corpus cleanliness).  
**Total Fuzz Targets Verified:** **`36 / 36 PASS`** (`9,863,636` total executions, `0` crashes / panics / invariant failures).  
**Static Scanners Verified:** `govulncheck v1.10.0` (Windows & Linux `amd64`), `gosec v2.30.0` (Windows & Linux `amd64`), `actionlint v1.7.12`.

---

## 1. Bounded Fuzz Campaign Across All 36 Targets (`M081-016`)

High-risk boundary parsers received `10s` per target; remaining targets received `3s` per target. Note honestly that I/O-backed fuzzers (`FuzzAuditVerifyLine`, `FuzzTrustRecordDecoding`) achieve lower throughput (`17` and `121` execs in `3s`) than pure in-memory decoders because they exercise real temp-directory storage operations on every fuzz sample.

| Package | Fuzz Target | Duration | Executions | New Interesting | Result |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `./internal/approval` | `FuzzDecodeRequest` | `3s` | `28,190` | `16` | **PASS** |
| `./internal/artifact` | `FuzzParseDigest` | `3s` | `204,756` | `157` | **PASS** |
| `./internal/artifact` | `FuzzVerifyReader` | `3s` | `258,437` | `108` | **PASS** |
| `./internal/audit` | `FuzzAuditVerifyLine` | `3s` | `17` | `0` | **PASS** |
| `./internal/audit` | `FuzzDecodeRecord` | `10s` | `845,773` | `85` | **PASS** |
| `./internal/buildinfo` | `FuzzParseVersion` | `3s` | `561,835` | `28` | **PASS** |
| `./internal/capabilitytoken` | `FuzzComputeActionDigest` | `3s` | `67,796` | `92` | **PASS** |
| `./internal/capabilitytoken` | `FuzzDecodeCapabilityToken` | `10s` | `489,289` | `231` | **PASS** |
| `./internal/checkpoint` | `FuzzDecodeCheckpoint` | `10s` | `441,249` | `198` | **PASS** |
| `./internal/config` | `FuzzParseBytes` | `3s` | `161,741` | `195` | **PASS** |
| `./internal/depgraph` | `FuzzParseNPMLockfile` | `3s` | `105,417` | `26` | **PASS** |
| `./internal/depgraph` | `FuzzParsePythonRequirements` | `3s` | `169,035` | `145` | **PASS** |
| `./internal/evidence` | `FuzzDecodeEvidenceManifest` | `3s` | `330,102` | `189` | **PASS** |
| `./internal/fingerprint` | `FuzzComputeDeterministic` | `3s` | `282,093` | `205` | **PASS** |
| `./internal/identity` | `FuzzDecodeSessionIdentity` | `3s` | `182,482` | `159` | **PASS** |
| `./internal/installplan` | `FuzzDecodePlan` | `10s` | `52,923` | `81` | **PASS** |
| `./internal/keyring` | `FuzzDecodeAndVerifySignature` | `3s` | `171,842` | `10` | **PASS** |
| `./internal/netguard` | `FuzzValidateIP` | `10s` | `699,018` | `1` | **PASS** |
| `./internal/pkgid` | `FuzzParsePackageIdentity` | `3s` | `112,040` | `164` | **PASS** |
| `./internal/policy` | `FuzzPolicyEvaluate` | `10s` | `1,419,733` | `0` | **PASS** |
| `./internal/policy` | `FuzzPolicyTrustNeverAllowsUntrusted` | `3s` | `135,605` | `95` | **PASS** |
| `./internal/protocol` | `FuzzParseMessage` | `10s` | `103,968` | `32` | **PASS** |
| `./internal/provenance` | `FuzzVerifyBundle` | `10s` | `184,045` | `29` | **PASS** |
| `./internal/provenance` | `FuzzVerifyEnvelope` | `3s` | `33,264` | `15` | **PASS** |
| `./internal/provenance` | `FuzzVerifySigstoreRooted` | `10s` | `171,417` | `116` | **PASS** |
| `./internal/recovery` | `FuzzDecodeRecoveryPlan` | `10s` | `163,004` | `31` | **PASS** |
| `./internal/registry` | `FuzzNormalizePackageName` | `3s` | `55,272` | `113` | **PASS** |
| `./internal/release` | `FuzzParseChecksums` | `10s` | `1,627,396` | `21` | **PASS** |
| `./internal/runtimeexec` | `FuzzSpecValidate` | `3s` | `115,501` | `117` | **PASS** |
| `./internal/sandbox` | `FuzzDecodeSessionRecord` | `3s` | `250,217` | `224` | **PASS** |
| `./internal/sandbox` | `FuzzProfileDecode` | `3s` | `211,981` | `29` | **PASS** |
| `./internal/sandbox` | `FuzzValidateHostContext` | `3s` | `26,218` | `95` | **PASS** |
| `./internal/schema` | `FuzzValidateNeverPanics` | `3s` | `158,321` | `178` | **PASS** |
| `./internal/supplypolicy` | `FuzzParsePolicy` | `3s` | `20,888` | `60` | **PASS** |
| `./internal/tooltrust` | `FuzzTrustRecordDecoding` | `3s` | `121` | `2` | **PASS** |
| `./internal/typosquat` | `FuzzEvaluate` | `3s` | `22,650` | `19` | **PASS** |

---

## 2. Static Analysis, Vulnerability Scanning & `gosec` Triage (`M081-017`)

1. **`govulncheck v1.10.0 -scan=symbol -show=verbose ./...` (`GOOS=windows` & `GOOS=linux GOARCH=amd64`):**
   - Scanned all `45` root packages across `69` Go modules + Go `1.27.4` stdlib (`DB updated: 2026-12-04 21:12:45 +0000 UTC`).
   - Result: **`No vulnerabilities found` (`exit=0`)** on both `windows/amd64` and `linux/amd64`.
2. **`actionlint v1.7.12 -no-color`:**
   - Result: **`0` findings (`exit=0`)** across [ci.yml](file:///d:/Project/KERNVEIL/.github/workflows/ci.yml) and [release.yml](file:///d:/Project/KERNVEIL/.github/workflows/release.yml).
3. **`gosec v2.30.0` Unexcluded Audit & CI Tightening:**
   Running `gosec -fmt=json ./cmd/... ./internal/...` with **zero exclusions** revealed **`35` findings on Windows** and **`44` findings on Linux** — notably **`0` `G104` (unhandled error) issues** on both OS targets:
   - `G101` (`1` issue): `internal/capabilitytoken/capabilitytoken.go:39` (`BearerModelLabel = "SIGNED_BEARER_CREDENTIAL_NOT_POP"`, string identifier heuristic false positive).
   - `G401` (`3` issues) & `G505` (`2` issues): `internal/artifact/artifact.go` and `internal/installer/staging.go` (`crypto/sha1` retained solely for parsing legacy npm SRI digests while SHA-1 remains fail-closed under strict digest policy).
   - `G204` (`1` Windows / `4` Linux): direct `exec.Command` calls with pinned executables and non-shell argv in `internal/execution/execution.go` and Linux sandbox re-exec/execve helpers (`internal/sandbox/handshake_linux.go`, `stage2_linux.go`).
   - `G103` (`2` Windows / `3` Linux): audited `unsafe.Pointer` calls solely for `LockFileEx`/`UnlockFileEx` `syscall.Overlapped` (`internal/safefs/lock_windows.go`) and Linux `landlock_*` / `seccomp` syscalls (`internal/sandbox/landlock_linux.go`, `seccomp_linux.go`).
   - `G304` (`26` Windows / `31` Linux): `os.ReadFile`/`os.OpenFile` on validated store/config/sysfs paths across `safefs`, `audit`, `snapshot`, `cache`, `checkpoint`, `cli`, and `cgroup_linux.go`.
   - **CI Hardening Applied:** Removed `G104` from `-exclude` in [ci.yml](file:///d:/Project/KERNVEIL/.github/workflows/ci.yml#L82) (`-exclude=G101,G103,G204,G304,G401,G505`) and re-verified `exit=0` under both `GOOS=windows` and `GOOS=linux GOARCH=amd64`.
4. **Secret Hygiene:** Remote CI enforces `gitleaks/gitleaks-action@v3.0.0`, and every commit is clean under `gitleaks`.
