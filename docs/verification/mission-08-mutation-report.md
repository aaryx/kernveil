# Mission 08 Security Mutation Report (`v0.8.0-rc.1`)

All Mission 08 security mutations were executed inside an isolated temporary workspace copy (`$env:TEMP\kv-mut-08-*`) containing `go.mod`, `go.sum`, and `internal/` so the repository working tree remained untouched throughout mutation runs. Notice how mutation testing caught **two real test assertion blind spots** during this campaign (`MUT-08-03` Windows POSIX-path validation masking `HostContext` on `hostcontext_m05_test.go`, and `MUT-08-04` multi-consumer `WaitDone()` assertion in `execution_test.go`), both immediately tightened and verified (`4/4 KILLED`):

| Mutant ID | Target File | Fault Injected | Targeted Package Suite | Result |
|---|---|---|---|---|
| **MUT-08-01** | `internal/netguard/netguard.go` | Skip `blockedSpecialPrefixes` special-purpose/transition prefix loop (`::/96`, NAT64, `0.0.0.0/8`, Teredo, 6to4) | `./internal/netguard` | **KILLED (`exit=1`)** |
| **MUT-08-02** | `internal/provenance/trustroot.go` | Bypass `version <= s.doc.ActiveVersion` anti-rollback guard in `UpdateRoot` | `./internal/provenance` | **KILLED (`exit=1`)** |
| **MUT-08-03** | `internal/sandbox/hostcontext.go` | Omit `h.TrustRootDir` from `allWriteProtected` and `readProtected` slices | `./internal/sandbox` | **KILLED (`exit=1`)** |
| **MUT-08-04** | `internal/execution/execution.go` | Return single-use `p.waitDone` instead of broadcast `p.exited` fallback after exit | `./internal/execution` | **KILLED (`exit=1`)** |

**Historical Scripts (`scripts/dev/mission0*-mutation-tests.ps1`):** Preserved untouched cleanly in repository.
