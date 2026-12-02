# KERNVEIL Runtime Trust Boundaries (Mission 03.1)

## 1. Trust Boundary Diagram

```text
+-------------------------------------------------------------------+
| UNTRUSTED ZONE                                                    |
| - Hostile/buggy AI client JSON-RPC input                          |
| - Untrusted upstream MCP server binary & child processes          |
| - Untrusted package metadata / lockfile strings / wheel tarballs  |
| - Manually authored profile files before strict Decode+Validate   |
+-------------------------------------------------------------------+
                 | Stdin/Stdout pipes          | Boundary pipe (FD 3..5)
                 v                             v
+-------------------------------------------------------------------+
| TRUSTED SUPERVISOR ZONE (kernveil)                                |
| - Profile strict JSON decode & canonical SHA-256 Digest           |
| - HostContext OS user & protected dir validation                  |
| - Executable symlink resolution & stage-2 re-verification         |
| - Pre-dispatch durable SHA-256 hash-chained audit journal         |
| - Independent /proc/<pid>/{status,ns/*} attestation verification  |
| - MCP protocol framing, catalog trust & deterministic policy      |
+-------------------------------------------------------------------+
                 | syscall / kernel ABI
                 v
+-------------------------------------------------------------------+
| KERNEL ENFORCEMENT BOUNDARY (linux/amd64, Landlock ABI >= 3)      |
| - Landlock path-beneath FS rules + ancestor traversal EXECUTE     |
| - 6 Namespaces (user, pid, mnt, net, ipc, uts) + UID 65534 drop   |
| - PR_SET_NO_NEW_PRIVS + Seccomp-BPF denylist v1 + RLIMIT_*        |
+-------------------------------------------------------------------+
```

## 2. Trusted vs. Independent Verification

| Property | Who Reports | Who Independently Verifies |
| :--- | :--- | :--- |
| Profile structural safety & protected overlaps | Supervisor | Supervisor + Stage 2 (`Profile.Validate`, `ValidateHostContext`) |
| `SessionID`, `ProfileDigest`, `Executable`, `SeccompDenied`, `DeniedProbes` | Stage 2 (`FD 4`) | Supervisor (`attestBoundary`) |
| `CapEff == 0`, `NoNewPrivs == 1`, `Seccomp == 2` | Stage 2 + Kernel | Supervisor reads `/proc/<pid>/status` directly (`verifyStatusFields`) |
| Namespace isolation (`pid`, `net`, `mnt`, `ipc`, `uts`, `user`) | Stage 2 + Kernel | Supervisor compares `/proc/<pid>/ns/*` vs `/proc/self/ns/*` inodes |
| Actual file/socket access denials inside workload | Confined workload | Kernel returns `EACCES`/`EPERM`/`ENETUNREACH`; host listener observes 0 connections |

## 3. Assumptions & Explicit Limitations

- Local supervisor attestation confirms process state on the same kernel; it is **not** hardware-backed remote attestation (TPM/SEV-SNP/TDX).
- Host same-UID administrators or root outside the sandbox retain kernel debug/rewrite privileges over host files and unanchored local audit logs.
- WSL2 (`6.6.87.2-microsoft-standard-WSL2`) mounts host drives over 9p; all Linux kernel guarantees measured to date apply strictly to the tested WSL2 profile until executed on a conventional distribution kernel.
