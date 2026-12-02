# Mission 03.1 Kernel Enforcement Assurance Report

**Target Kernel Tested:** `Linux 6.6.87.2-microsoft-standard-WSL2 x86_64` (`docker-desktop` WSL2 distribution)  
**Conventional Distribution Linux Kernel (bare-metal / Ubuntu / Debian):** `NOT RUN` (unavailable in workspace environment)  
**Host Development OS:** Windows (`amd64`), portable refusal verified via `TestCLI_SandboxSubcommandsAndFailClosedProxyInstall` and `TestProfileAuthorizesExecutableAndPortableStartConfined`

---

## 1. Kernel Capabilities Measured (`kernveil sandbox doctor --json`)

| Mechanism | Observed Value | Notes |
|---|---|---|
| User namespace (`CLONE_NEWUSER`) | Supported (`uid=65534 nobody`) | Supervisor maps current UID -> `65534`; non-privileged child isolation verified |
| Mount namespace (`CLONE_NEWNS`) | Supported | Isolated mount propagation + read-only/tmpfs bounds |
| PID namespace (`CLONE_NEWPID`) | Supported | Confined workload sees isolated PID tree (`TestProcessNamespaceHidesHostProcesses`) |
| Network namespace (`CLONE_NEWNET`) | Supported | Loopback-less network namespace blocks host loopback TCP & egress (`TestNetworkNamespaceHasNoConnectivity`, `TestConfinedMCPGateway_EndToEnd`) |
| IPC & UTS namespaces | Supported | `CLONE_NEWIPC | CLONE_NEWUTS` active |
| Landlock LSM | ABI `3` | Ruleset creation + path_beneath enforcement (`fs` read/write/exec rules + exact file grants) |
| Seccomp-BPF (`PR_SET_SECCOMP`) | Supported (`SECCOMP_RET_ERRNO(EPERM)`) | Syscall filtering active (`TestSeccompDeniesDocumentedSyscallInWorkload`) |
| `PR_SET_NO_NEW_PRIVS` + Capabilities | Enforced | `verifyStatusFields` attests `NoNewPrivs == 1`, `CapEff == 0`, `CapPrm == 0`, `CapInh == 0`, `Seccomp == 2` |

---

## 2. Hardened Kernel Boundary Controls (Mission 03.1)

1. **Profile & HostContext Separation (`internal/sandbox/profile.go`, `hostcontext.go`):**
   - `rejectsSensitiveRoot` checks every path segment against sensitive credential roots (`.ssh`, `.aws`, `.gnupg`, etc.) and `/root`, blocks wholesale `/proc` and `/sys` exposure, and rejects `write_files` inside `exec_roots`.
   - `ValidateHostContext` rejects any manual or generated profile exposing `HomeDir` (`ReadRoots`, `WriteRoots`, `ExecRoots`, `WorkDir`) or overlapping writes on `AuditDir`, `StateDir`, `PolicyDirs`, `TrustDirs`, or `ArtifactDirs` (while keeping `ArtifactDirs` readable for offline installers).
2. **File Descriptor & Stage-2 Hygiene (`internal/sandbox/stage2_linux.go`):**
   - Stage 2 enforces `syscall.CloseOnExec` across FDs `3..5` upon entry so only `stdin`/`stdout`/`stderr` cross `syscall.Exec`.
   - `EnsureTmpDir` sets owner UID/GID to `confinedUID` (`65534`) when supervisor `euid == 0`, resolving `EACCES` for `nobody` workloads under `0700` `TMPDIR`.
3. **Two-Phase Boundary Attestation (`internal/sandbox/handshake_linux.go`):**
   - Stage 2 echoes `SessionID`, `ProfileDigest`, `Executable`, `Uid`, `SeccompDenied`, and namespace IDs into `BoundaryEvidence` before `syscall.Exec`.
   - Supervisor validates `verifyBoundaryEvidence` (non-empty `SessionID` matching `launchSpec.SessionID`, matching `ProfileDigest`, `Executable`, non-zero UID, namespace/status fields) and reads `/proc/<pid>/status` + `/proc/<pid>/ns/*` before marking `Result.Confined = true`.
4. **Executable Integrity Contract (`internal/sandbox/profile.go`, `linux_enforcement_test.go`):**
   - Symlinks outside authorized `exec_roots` and unauthorized directory copies are resolved via `filepath.EvalSymlinks` and refused prior to launch (`TestExecutableContract_SymlinkAndUnauthorizedCopy`).

---

## 3. Linux Kernel Enforcement Suite Summary

All compiled Linux binaries ran in `docker-desktop` WSL2 (`0` tests skipped in kernel suites):
- `sandbox.test`: **PASS** (`TestLaunchEstablishesAttestedBoundary`, `TestFilesystemAllowedReadAndWrite`, `TestFilesystemDeniesOutsideReadRoots`, `TestFilesystemDeniesWriteOutsideWriteRoots`, `TestFilesystemDeniesHostPolicyAndState`, `TestNetworkNamespaceHasNoConnectivity`, `TestEnvironmentAllowlistDropsAmbientSecrets`, `TestProcessNamespaceHidesHostProcesses`, `TestResourceLimitFileSizeEnforced`, `TestTimeoutTerminatesWorkloadAndCleansUp`, `TestSeccompDeniesDocumentedSyscallInWorkload`, `TestStartConfined_InteractiveStdioAndStderrBackpressure`, `TestStartConfined_ContextCancelTerminatesPromptly`, `TestAttestation_RejectsMismatchMissingAndCorruptEvidence`, `TestExecutableContract_SymlinkAndUnauthorizedCopy`, `TestManualProfile_HomeDirBlockedAtLaunch`).
- `runtimeexec.test`: **PASS** (`TestModeConfined_EndToEndOnLinux`).
- `installer.test`: **PASS** (`TestMediator_RealConfinedRunnerOnLinux`, `TestMediator_ConfinedSandboxPreflightAndEnforcement`).
- `integration.test`: **PASS** (`TestConfinedMCPGateway_EndToEnd`).
