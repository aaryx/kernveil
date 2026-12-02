# Process Confinement Contract

Enforcement: `CLONE_NEWPID` + `CLONE_NEWUSER` + `no_new_privs` + seccomp denylist +
`Pdeathsig`/`Setpgid` + supervisor reaping and leftover accounting. Verified on
`6.6.87.2-microsoft-standard-WSL2`.

## 1. Guaranteed properties

- The workload is the init process of a new pid namespace. Host processes are not visible to it as
  ordinary filesystem state, because `/proc` is not granted, and host pids are not addressable
  through the namespace's pid numbering.
- `user` namespace: the workload has no effective capabilities on the host. The supervisor reads
  `/proc/<pid>/status` itself and requires `CapEff=0000000000000000`; stage 2's self-report is not
  trusted. `verifyStatusFields` is unit-tested against retained-capability, missing-`no_new_privs`
  and absent-seccomp cases.
- `no_new_privs` is set before `exec`, so setuid binaries and file capabilities cannot raise
  privilege inside the boundary.
- `Seccomp=2` is required; a workload that is not filtered fails attestation (`exit 4`).
- The workload runs in its own process group with `Pdeathsig`, so supervisor death kills it.
- After the workload exits, the supervisor reaps it, counts remaining processes in the workload's
  pid namespace and records `leftover_processes`. A non-zero count is visible in the session record.
- 100 sequential launches produced 0 zombies and 0 surviving processes.

## 2. Denied syscalls (denylist v1, defence in depth)

The filter kills no syscall wholesale and returns `EPERM` for the documented deny set, including
`ptrace`, `mount`/`umount2`, `bpf`, `init_module`/`finit_module`/`delete_module`, `kexec_load`,
`reboot`, `swapon`/`swapoff`, `pivot_root`, `chroot`, `setns`/`unshare`, `keyctl`/`add_key`/
`request_key`, `perf_event_open`, `userfaultfd`, `io_uring_setup` and the `*_handle_at` family.

Measured: a real Go workload calling `ptrace(PTRACE_ATTACH, 0, 0)` observes `EPERM`, while every
other syscall in that workload (file writes, exits) succeeds. Before the layout fix, this filter
denied everything and workloads died with `SIGTRAP`; that defect is recorded in the defect register.

The denylist is deliberately small and is **not** the boundary. Syscalls not listed are allowed; the
boundary is namespaces + Landlock + credentials.

## 3. Not guaranteed

- **Signal isolation across namespaces.** A host process with the right uid and namespace
  relationship may still deliver signals to the mapped uid; the supervisor only guarantees that its
  own workload tree is killed.
- **Descendant confinement of applets.** See the filesystem contract: a multi-call binary authorises
  its applets.
- **Interactive sessions.** There is no pty allocation or attach mechanism; sessions are recorded and
  inspectable, and `session stop` refuses sessions that are not running.
- **Resource partitioning across concurrent launches.** `RLIMIT_NPROC` is per-uid; concurrent
  confined launches share the mapped uid and therefore share that budget.

## 4. Verification points

- `TestLaunchEstablishesAttestedBoundary` — CapEff, `no_new_privs`, seccomp mode, six namespace
  inodes, denied probes, leftover count.
- `TestVerifyStatusFieldsRejectRetainedPrivileges` — supervisor cross-check rejects non-conforming
  status (added after mutation `M4` survived without it).
- `TestProcessNamespaceHidesHostProcesses` — `/proc` denial plus namespace separation.
- `TestSeccompDeniesDocumentedSyscallInWorkload` — `ptrace` returns `EPERM` inside.
- `TestTimeoutTerminatesWorkloadAndCleansUp` — timeout kills the tree, leftovers 0.
- `TestStopSessionRefusesUnownedRecord` — session stop refuses records it does not own.
