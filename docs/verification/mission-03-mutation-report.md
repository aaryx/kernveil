# Mission 03 Mutation Report

Method: remove or disable exactly one security control at a time in the sandbox package, rebuild, run
the test that is supposed to cover it, then restore the source. A mutant is **killed** when the test
fails and **survived** when the suite still passes. Script: `.tools/tmp/mutants.sh` (scratch, not
shipped); each mutant was applied to a backup copy and restored afterwards.

## 1. Results

| ID | Mutation | Covering test | Result |
| --- | --- | --- | --- |
| M1 | `Validate`: mode check disabled (`if false && p.Mode != ModeConfined`) | `TestProfile*` (Windows) | KILLED |
| M2 | `writeAccess`: `MAKE_REG` removed from writable roots | `TestFilesystemAllowedReadAndWrite` (native kernel) | KILLED |
| M3 | stage 2 passes empty `Limits{}` instead of profile limits | `TestResourceLimitFileSizeEnforced` (native kernel) | KILLED |
| M4 | supervisor `/proc` `CapEff` cross-check disabled | `TestVerifyStatusFieldsRejectRetainedPrivileges` | KILLED |
| M5 | `Environment`: allowlist filter disabled | `TestEnvironmentAllowlistDropsAmbientSecrets` (native kernel) | KILLED |

Score: 5/5 killed after one gap was closed.

## 2. The gap M4 exposed

M4 initially **survived**. Stage 2's self-report still required `CapEff=0`, so no end-to-end test
failed when the supervisor's independent `/proc` reading was disabled — meaning the second,
independent verification was unverified itself. That is exactly the failure mode the two-phase design
exists to prevent.

Fix: the three supervisor-side comparisons were extracted into `verifyStatusFields(fields
map[string]string) error` and covered by `TestVerifyStatusFieldsRejectRetainedPrivileges`, which feeds
synthetic `/proc` status maps with retained capabilities, `NoNewPrivs=0`, `Seccomp=0` and a missing
`CapEff` field. With that test the mutant is killed.

## 3. What is not covered

- The network path has no mutant: `TestNetworkNamespaceHasNoConnectivity` proves *absence of
  reachability* rather than the removal of a named control, so disabling `CLONE_NEWNET` would make
  the workload share the supervisor's namespace and be caught, but there is no separate mutation run
  recorded for it. Treat this as an open item.
- Symlink re-pointing between authorisation and exec (`re-resolve before exec`) is implemented but not
  fault-injected; a mutant that removed the re-check would currently survive. Recorded as a gap.
- The audit chain is mutated at the file level in acceptance (record deleted → `audit verify` exit 4),
  not through source mutation.
- Mutation testing is manual and scoped to the sandbox package; no mutation tool is installed
  (mission 02 history: `go-mutesting` not available offline).
