# Mission 03.1 Security Invariant Mutation Report

**Mission:** 03.1  
**Mutation Suite:** `M031-01` through `M031-06` (`6/6 CAUGHT / KILLED`)  
**Method:** Isolated temporary repository copies; each security invariant is mutated so the Go package compiles cleanly (`CGO_ENABLED=0`), and targeted unit or WSL2 Linux enforcement regression tests execute to verify failure (`exit=1`). Real workspace remains untouched.

---

## Results Summary

| ID | Target Package | Platform | Mutation Description | Catching Test | Outcome |
|---|---|---|---|---|---|
| `M031-01` | `./internal/sandbox` | Linux (WSL2) | Bypass `SessionID` binding verification in `verifyBoundaryEvidence` (`attestBoundary`) | `TestAttestation_RejectsMismatchMissingAndCorruptEvidence` | `CAUGHT (KILLED)` (`exit=1`) |
| `M031-02` | `./internal/sandbox` | Linux (WSL2) | Bypass supervisor `CapEff == 0` privilege-drop verification in `verifyStatusFields` | `TestVerifyStatusFieldsRejectRetainedPrivileges` | `CAUGHT (KILLED)` (`exit=1`) |
| `M031-03` | `./internal/sandbox` | Windows | Bypass `HostContext` home directory rejection on manual profiles | `TestValidateHostContext_ManualAndGeneratedProfiles` | `CAUGHT (KILLED)` (`exit=1`) |
| `M031-04` | `./internal/sandbox` | Windows | Weaken credential root path refusal from all segments to leaf segment only | `TestProfileStructuralHardening_SegmentsAndProtectedPaths` | `CAUGHT (KILLED)` (`exit=1`) |
| `M031-05` | `./internal/installer` | Windows | Skip mandatory `sandbox.Prepare` confinement preflight in `installer.Mediator` | `TestMediator_ConfinedSandboxPreflightAndEnforcement` | `CAUGHT (KILLED)` (`exit=1`) |
| `M031-06` | `./internal/cli` | Windows | Allow `kernveil proxy --profile` to silently downgrade to `ModeUnconfined` off Linux | `TestCLI_SandboxSubcommandsAndFailClosedProxyInstall` | `CAUGHT (KILLED)` (`exit=1`) |

---

## Diagnostic Note (`M031-01` Isolation Fix)

An initial mutation run against `attestBoundary` revealed that mutating the `SessionID` check directly after `/proc/<pid>/status` lookups could be masked when unit tests passed a mock PID (`os.Getpid()`). Extracting `verifyBoundaryEvidence(ev, spec)` as the first step inside `attestBoundary` isolated structured evidence verification, and unit test `TestAttestation_RejectsMismatchMissingAndCorruptEvidence` now deterministically kills `M031-01`.
