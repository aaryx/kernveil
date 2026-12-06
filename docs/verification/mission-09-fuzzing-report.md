# Mission 09 Fuzzing & Static Security Analysis Report (`Task 22`, `Task 24`)

**Execution Environment:** Go `go1.27.4 windows/amd64` (`CGO_ENABLED=0`) on `feature/mission-09-production-qualification`.  
**Total Fuzz Targets Verified:** **`36 / 36 PASS`** (`7,047,279` total executions across bounded `3s`–`4s` fuzz campaigns, `0` crashes / panics / invariant failures).  
**Static Scanners Verified:** `govulncheck v1.10.0` (Windows & Linux `amd64`), `gosec v2.30.0`, `actionlint v1.7.12`, `go vet ./...`, `go mod verify`.

---

## 1. Bounded Fuzz Campaign Across All 36 Targets (`Task 22`)

| Package | Fuzz Target | Wall Time | Executions | New Interesting | Result |
|---|---|---:|---:|---:|---|
| `./internal/approval` | `FuzzDecodeRequest` | `8.15s` | `187,962` | `222` (total `240`) | **PASS** |
| `./internal/artifact` | `FuzzParseDigest` | `8.27s` | `64,572` | `26` (total `186`) | **PASS** |
| `./internal/artifact` | `FuzzVerifyReader` | `6.26s` | `271,009` | `59` (total `169`) | **PASS** |
| `./internal/audit` | `FuzzAuditVerifyLine` | `5.84s` | `18` | `0` (total `1`) | **PASS** |
| `./internal/audit` | `FuzzDecodeRecord` | `7.09s` | `190,974` | `73` (total `163`) | **PASS** |
| `./internal/buildinfo` | `FuzzParseVersion` | `7.83s` | `880,241` | `22` (total `221`) | **PASS** |
| `./internal/capabilitytoken` | `FuzzComputeActionDigest` | `7.22s` | `102,454` | `25` (total `118`) | **PASS** |
| `./internal/capabilitytoken` | `FuzzDecodeCapabilityToken` | `8.24s` | `160,226` | `27` (total `319`) | **PASS** |
| `./internal/checkpoint` | `FuzzDecodeCheckpoint` | `8.96s` | `250,535` | `35` (total `381`) | **PASS** |
| `./internal/config` | `FuzzParseBytes` | `7.44s` | `121,457` | `30` (total `228`) | **PASS** |
| `./internal/depgraph` | `FuzzParseNPMLockfile` | `7.62s` | `182,037` | `184` (total `213`) | **PASS** |
| `./internal/depgraph` | `FuzzParsePythonRequirements` | `7.89s` | `138,097` | `42` (total `189`) | **PASS** |
| `./internal/evidence` | `FuzzDecodeEvidenceManifest` | `7.98s` | `235,561` | `136` (total `327`) | **PASS** |
| `./internal/fingerprint` | `FuzzComputeDeterministic` | `8.01s` | `371,352` | `76` (total `284`) | **PASS** |
| `./internal/identity` | `FuzzDecodeSessionIdentity` | `7.37s` | `339,403` | `110` (total `272`) | **PASS** |
| `./internal/installplan` | `FuzzDecodePlan` | `7.59s` | `124,703` | `110` (total `194`) | **PASS** |
| `./internal/keyring` | `FuzzDecodeAndVerifySignature` | `6.23s` | `237,440` | `4` (total `16`) | **PASS** |
| `./internal/netguard` | `FuzzValidateIP` | `5.63s` | `270,334` | `0` (total `62`) | **PASS** |
| `./internal/pkgid` | `FuzzParsePackageIdentity` | `8.27s` | `131,886` | `40` (total `208`) | **PASS** |
| `./internal/policy` | `FuzzPolicyEvaluate` | `6.58s` | `505,171` | `0` (total `104`) | **PASS** |
| `./internal/policy` | `FuzzPolicyTrustNeverAllowsUntrusted` | `6.93s` | `124,206` | `12` (total `110`) | **PASS** |
| `./internal/protocol` | `FuzzParseMessage` | `7.72s` | `84,165` | `16` (total `194`) | **PASS** |
| `./internal/provenance` | `FuzzVerifyBundle` | `12.26s` | `27,294` | `4` (total `320`) | **PASS** |
| `./internal/provenance` | `FuzzVerifyEnvelope` | `6.95s` | `51,778` | `91` (total `109`) | **PASS** |
| `./internal/provenance` | `FuzzVerifySigstoreRooted` | `6.98s` | `25,315` | `13` (total `247`) | **PASS** |
| `./internal/recovery` | `FuzzDecodeRecoveryPlan` | `9.06s` | `169,528` | `26` (total `379`) | **PASS** |
| `./internal/registry` | `FuzzNormalizePackageName` | `6.97s` | `54,090` | `20` (total `137`) | **PASS** |
| `./internal/release` | `FuzzParseChecksums` | `7.73s` | `569,772` | `8` (total `160`) | **PASS** |
| `./internal/runtimeexec` | `FuzzSpecValidate` | `7.92s` | `206,209` | `27` (total `147`) | **PASS** |
| `./internal/sandbox` | `FuzzDecodeSessionRecord` | `7.89s` | `408,087` | `80` (total `307`) | **PASS** |
| `./internal/sandbox` | `FuzzProfileDecode` | `8.49s` | `258,815` | `29` (total `444`) | **PASS** |
| `./internal/sandbox` | `FuzzValidateHostContext` | `7.07s` | `102,219` | `119` (total `216`) | **PASS** |
| `./internal/schema` | `FuzzValidateNeverPanics` | `7.98s` | `151,350` | `55` (total `237`) | **PASS** |
| `./internal/supplypolicy` | `FuzzParsePolicy` | `10.46s` | `28,760` | `65` (total `128`) | **PASS** |
| `./internal/tooltrust` | `FuzzTrustRecordDecoding` | `6.63s` | `556` | `6` (total `11`) | **PASS** |
| `./internal/typosquat` | `FuzzEvaluate` | `7.46s` | `19,703` | `13` (total `172`) | **PASS** |

*Note: No corpus files were written into the tracked working tree.*

---

## 2. Static Security & Supply-Chain Scans (`Task 24`)

1. **`go mod verify`:** `all modules verified` (`exit 0`).
2. **`go vet ./...`:** `0` diagnostics (`exit 0`).
3. **`actionlint v1.7.12 -no-color`:** `0` findings (`exit 0`) across [ci.yml](file:///d:/Project/KERNVEIL/.github/workflows/ci.yml) and [release.yml](file:///d:/Project/KERNVEIL/.github/workflows/release.yml).
4. **`govulncheck v1.10.0 -scan=symbol ./...` (`windows/amd64` & `GOOS=linux GOARCH=amd64`):** `No vulnerabilities found.` (`exit 0` on both targets).
5. **Compiled Runtime Module Scope (`go list -deps ./cmd/...`):** `68` external Go modules (`0` ML/LLM/embeddings/vector-DB dependencies).
6. **`gosec v2.30.0`:**
   - CI profile (`-quiet -exclude=G101,G103,G204,G304,G401,G505 ./cmd/... ./internal/...`): **`0` issues (`exit 0`)**, preserving strict `G104` unhandled-error enforcement across all packages.
   - Unexcluded baseline triage (`gosec -fmt=json ./cmd/... ./internal/...`): `35` expected intentional hits (`G304: 26` validated/root-bounded file paths; `G401: 3` + `G505: 2` weak-hash constants/legacy compat helpers; `G103: 2` Linux raw syscall wrappers; `G101: 1` non-secret pattern constant; `G204: 1` `os/exec` mediator entrypoint with allowlisted non-shell args).
