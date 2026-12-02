# Runtime Threat Model (Mission 03)

Scope: a workload executed through `kernveil run` / the sandbox supervisor. The workload is treated
as untrusted code that will attempt to read secrets, write outside its workspace, reach the network,
escalate privileges, exhaust resources, or persist.

Non-goals: defending the host kernel itself, defending against a malicious root on the host, and
hiding the fact that a workload ran. Those are stated as out of scope rather than assumed solved.

## 1. Assets

| Asset | Why it matters |
| --- | --- |
| Host files outside the workspace (home, SSH keys, cloud credentials, browser profiles) | direct credential theft |
| The workspace outside the writable roots | source/dependency tampering |
| The audit journal | evidence integrity |
| Session state records | operator visibility and stop capability |
| Host network and loopback services | lateral movement, data exfiltration |
| Host process tree and namespaces | inspection, signal injection, ptrace |
| Host resources (CPU, memory, disk, pids) | denial of service |
| Ambient environment variables | token leakage (agents, cloud CLIs) |

## 2. Adversaries

- **A1 Untrusted package postinstall script.** Runs arbitrary code with the invoking user's rights,
  reads `~/.npmrc`, `~/.ssh`, cloud tokens, calls the network.
- **A2 A malicious tool/MCP server** invoked through KERNVEIL.
- **A3 A compromised dependency** that behaves normally until it decides to exfiltrate.
- **A4 An operator mistake** (a profile that is too broad) — handled by validation, not by the kernel.
- **A5 A local attacker with the same uid but outside the boundary** — partially handled by the
  hashed audit chain and session ownership checks; explicitly not fully handled.

## 3. Threats and controls

| # | Threat | Control | Verified? |
| --- | --- | --- | --- |
| T1 | Read host secrets by absolute path | Landlock read roots only | yes: sentinel `EACCES` |
| T2 | Read secrets via `/proc/<pid>/environ` | `/proc` not granted; pid namespace separates processes | yes: `/proc/1/comm` denied |
| T3 | Write/modify host files or source | Landlock write roots only, no `EXECUTE` on write roots | yes: escape write denied, file absent |
| T4 | Tamper with audit evidence | journal outside all grants; hash chain; protected-path validation | yes: read and append both denied; tampered journal fails verify (exit 4) |
| T5 | Exfiltrate over the network | `CLONE_NEWNET`, loopback down, no route | yes: host listener never reached |
| T6 | Reach host loopback services | separate net namespace, no veth | yes: measured |
| T7 | Gain capabilities / setuid escalation | user namespace + `no_new_privs` + CapEff=0 attested | yes: supervisor `/proc` cross-check |
| T8 | Escape via denied syscalls (ptrace, mount, bpf, modules) | seccomp denylist v1 | yes: `ptrace` → `EPERM` from a Go workload |
| T9 | Hide in the process tree, survive supervisor exit | pid namespace + `Pdeathsig` + process group kill + leftover count | yes: 0 leftovers over 100 runs |
| T10 | Consume unbounded resources | `RLIMIT_CPU/AS/NOFILE/NPROC/FSIZE/CORE` | yes: `RLIMIT_FSIZE` truncation measured, NPROC verified after set |
| T11 | Steal ambient tokens | explicit env allowlist, fixed values win, dangerous names dropped | yes: canary and `SSH_AUTH_SOCK` absent |
| T12 | Inherit a permissive policy silently | strict schema, mandatory controls, digest in audit, no downgrade | yes: CLI acceptance |
| T13 | Run an unauthorised binary | `allowed_executables` on resolved paths, re-checked before exec | partial: multi-call binaries authorise their applets (documented) |
| T14 | Re-point a symlink between authorisation and exec | stage 2 re-resolves and compares before `syscall.Exec` | implemented, not separately fault-injected |
| T15 | Crash the supervisor to skip attestation | workload is not started until the ACK; failure paths record `SANDBOX_*_FAILED` | yes: stated in tests for confinement/attestation failures |

## 4. Residual risks (accepted, documented)

1. **Multi-call binaries.** Authorising `/bin/busybox` authorises every applet reachable through it.
   Any path that resolves to an authorised object is executable. A descendant-applet allowlist is not
   expressible with Landlock's hierarchical `EXECUTE`.
2. **No `/proc` grant.** Workloads that need `/proc/self` require an explicit grant; granting host
   `/proc` exposes unrelated process metadata, so generated profiles never include it.
3. **Namespace-only network isolation.** There is no in-boundary per-address policy; a workload can
   talk to anything the namespace can route, which here is nothing.
4. **Kernel trust.** Landlock, namespaces and seccomp are kernel code; a kernel vulnerability defeats
   the boundary. Nothing in this repository claims otherwise.
5. **WSL2 scope.** Verification ran on `6.6.87.2-microsoft-standard-WSL2`, not a distribution
   kernel. A native-Linux run remains an open verification item.
6. **Same-uid host attacker.** A process with the same uid can rewrite the audit journal and session
   records; the hash chain detects naive truncation/modification but is not an external anchor.
7. **Supply chain.** Digests and signatures identify artifacts; they do not prove safety. Mission 03
   does not change the supply-chain posture.
