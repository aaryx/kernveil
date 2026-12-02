# KERNVEIL — Security Invariant Mutation Testing Report (Mission 00.1)

**Verification Date:** 2026-11-29  
**Method:** Isolated temporary repository copies (`go.mod`, `cmd/`, `internal/`, `testdata/`, `tests/`) mutated one security invariant at a time, compiled and executed against the Go test suite via `.tools/go/bin/go.exe` (`CGO_ENABLED=0`), and discarded after verification (`0` mutations left in workspace).

| ID | Target File | Security Invariant Weakened | Target Package | Outcome | Detecting Test |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MUT-01` | `internal/policy/policy.go` | Flipped default-deny unmatched fallback to `Allowed=true` (`ActionAllow`) | `./internal/policy` | **CAUGHT (KILLED)** (`exit=1`) | `TestEngine_EvaluatePrecedenceAndDeterminism` |
| `MUT-02` | `internal/policy/policy.go` | Inverted rule precedence to evaluate `ALLOW` before `DENY` | `./internal/policy` | **CAUGHT (KILLED)** (`exit=1`) | `TestEngine_EvaluatePrecedenceAndDeterminism` |
| `MUT-03` | `internal/gateway/gateway.go` | Ignored mandatory pre-dispatch `audit.Append` error (`_, _ = ...`, fail-open) | `./tests/integration` | **CAUGHT (KILLED)** (`exit=1`) | `TestGateway_EndToEndMediationAndSecurityInvariants` |
| `MUT-04` | `internal/supplychain/supplychain.go` | Returned `Allowed: true` when registry `FetchMetadata` failed / returned 404 | `./internal/supplychain` | **CAUGHT (KILLED)** (`exit=1`) | `TestChecker_MockRegistriesAndAgePolicy` |
| `MUT-05` | `internal/audit/audit.go` | Bypassed `rec.RecordHash != wantHash` check during `VerifyFile` | `./internal/audit` | **CAUGHT (KILLED)** (`exit=1`) | `TestJournal_AppendVerifyRedactAndCorruption` |
| `MUT-06` | `internal/protocol/protocol.go` | Disabled `len(line)+len(frag) > maxBytes` frame bound in `ReadLineBounded` | `./internal/protocol` | **CAUGHT (KILLED)** (`exit=1`) | `TestReadLineBounded_OversizedFrame` |

**Summary:** `6 / 6` (`100%`) injected security regressions killed by deterministic tests.
