# Mission 03.1 Fuzz Testing Report

**Mission:** 03.1  
**Duration per Target:** `10s` (`-fuzztime=10s`, Go native `testing.F`, `CGO_ENABLED=0`)  
**Total Crashes / Panics / Failures:** `0` across all `9` targets

---

## Fuzz Targets & Observed Executions

| Target | Package | Executions (`10s`) | Corpus Size | Crashes |
|---|---|---|---|---|
| `FuzzPolicyEvaluate` | `./internal/policy` | `1,395,458` | `97` | `0` |
| `FuzzDecodeSessionRecord` | `./internal/sandbox` | `1,083,555` | `361` | `0` |
| `FuzzSpecValidate` | `./internal/runtimeexec` | `573,460` | `128` | `0` |
| `FuzzNormalizePackageName` | `./internal/registry` | `360,628` | `180` | `0` |
| `FuzzProfileDecode` | `./internal/sandbox` | `317,568` | `420` | `0` |
| `FuzzValidateHostContext` | `./internal/sandbox` | `209,700` | `249` | `0` |
| `FuzzParseMessage` | `./internal/protocol` | `115,339` | `302` | `0` |
| `FuzzParseBytes` | `./internal/config` | `92,691` | `279` | `0` |
| `FuzzAuditVerifyLine` | `./internal/audit` | `15` | `1` | `0` |

*(Note: `FuzzAuditVerifyLine` opens/verifies line payloads against disk audit fixtures, bounding exec rate.)*

---

## New Targets Introduced in Mission 03.1

- `FuzzValidateHostContext` (`internal/sandbox/fuzz_test.go`): exercises arbitrary `Profile` + `HostContext` path permutations to ensure protected path normalization, home-directory refusal, and `AuditDir`/`StateDir`/`PolicyDirs`/`TrustDirs`/`ArtifactDirs` separation never panic or accept invalid paths.
- `FuzzDecodeSessionRecord` (`internal/sandbox/fuzz_test.go`): exercises untrusted session record JSON decoding and validation.
- `FuzzSpecValidate` (`internal/runtimeexec/fuzz_test.go`): exercises `runtimeexec.Spec.Validate` across arbitrary command/mode/profile/host-context combinations.
