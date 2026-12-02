# Secure Execution Runtime (Mission 03)

Status: implemented for `linux/amd64`; verified on a WSL2 kernel, not on native bare-metal Linux.
Everything below describes kernel enforcement that was measured on the host recorded in
`docs/verification/mission-03-closure-report.md`. Mediation without a kernel boundary is never
described as confinement.

## 1. What the runtime is

KERNVEIL previously had three modes: `GATEWAY` (default), `MONITOR`, and a `CONFINED` mode that was
declared but not implemented. Mission 03 implements `CONFINED` as a real kernel boundary for
`linux/amd64`, adds a validated profile model, a supervisor, a launch handshake, session records,
and CLI surface. On every other platform `CONFINED` refuses to start with an explicit
"missing: kernel enforcement backend" error and exits `2`. There is no silent downgrade.

## 2. Boundary composition

A confined launch is the intersection of independent kernel mechanisms. Each one is necessary;
none alone is the boundary.

| Domain | Mechanism | Where it is applied | Failure behaviour |
| --- | --- | --- | --- |
| Filesystem | Landlock LSM ruleset (ABI 3) | stage 2, before exec | setup error aborts the launch |
| Filesystem view | `CLONE_NEWNS` (private propagation) | clone | clone error aborts |
| Process | `CLONE_NEWPID` + `CLONE_NEWUSER` | clone | clone error aborts |
| Network | `CLONE_NEWNET` (loopback only, left down) | clone | clone error aborts |
| IPC / UTS | `CLONE_NEWIPC`, `CLONE_NEWUTS` | clone | clone error aborts |
| Credentials | uid/gid map to one unprivileged host uid (65534) | clone + stage 2 | attestation fails |
| Privilege escalation | `prctl(PR_SET_NO_NEW_PRIVS)` | stage 2 | attestation fails |
| Syscall surface | seccomp-BPF denylist v1 (defence in depth) | stage 2 | `Seccomp=2` required by attestation |
| Resources | `RLIMIT_*` (CPU, AS, NOFILE, NPROC, FSIZE, CORE) | stage 2 | set failure aborts |
| Environment | allowlist + pinned fixed values | supervisor builds env | ambient secrets never inherited |
| Audit | hash-chained `pre_dispatch_audit` | supervisor, before dispatch | audit failure refuses dispatch |

The profile model requires all thirteen controls (`MandatoryControls()`); a profile that omits one
is rejected by validation, not weakened at runtime.

## 3. Two-phase launch handshake

The workload never runs before the supervisor has independently attested the boundary.

```
supervisor (host)                      stage 2 (child, in new namespaces)
  fork/exec cmd/kernveil __sandbox_stage2
    pipes: fd3 spec, fd4 evidence, fd5 ack
                                     read spec (strict JSON, unknown fields rejected)
                                     observe /proc/self (pre-Landlock)
                                     chdir work_dir
                                     Landlock ruleset + restrict_self
                                     seccomp denylist (ALLOW fall-through, ERRNO last)
                                     setrlimit
                                     self-probes: denied read, denied write, denied exec
                                     write evidence on fd4
    read evidence, verify digest, ABI, NoNewPrivs, Seccomp
    read /proc/<pid>/status: CapEff=0, NoNewPrivs=1, Seccomp=2
    compare namespace inodes: pid, mnt, net, ipc, uts, user all differ
    write single ACK byte on fd5
                                     re-resolve executable, confirm authorized object
                                     syscall.Exec(executable, argv, env)
    wait, reap, count leftovers, record session, append audit
```

Consequences worth stating plainly:

- A stage 2 that cannot establish a control reports the failure and the launch is recorded as
  `SANDBOX_CONFINEMENT_FAILED` (exit `4`); the workload is never executed.
- The supervisor's own `/proc` reading is authoritative; stage 2's self-report alone is never
  accepted. `verifyStatusFields` is unit-tested against synthetic non-conforming values.
- The ACK is one byte and carries no authority: stage 2 applies its controls before reading it.

## 4. Profile model

Strict JSON, schema version `1`, decoded with a duplicate-key walker and
`DisallowUnknownFields`. Validation rejects permissive shapes rather than interpreting them:

- `mode` must be `CONFINED`.
- Read roots may not be `/`, a home directory, or any protected path (audit journal, state dir).
- Write roots may not overlap the audit journal, the session state directory, or any read root the
  profile treats as policy input.
- `allowed_executables` must be absolute, existing, executable files, and must resolve inside an
  exec root.
- Every mandatory control name must be present in `required_controls`.
- Environment: explicit allowlist only; fixed variables always win over ambient values; dangerous
  names (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `GCONV_PATH`, `PERL5LIB`, …) are dropped even if listed.

`Digest()` canonicalises the decoded profile (sorted slices, sorted map keys, normalised empty
collections) so encode → decode → digest is stable. The digest is what the audit journal records and
what stage 2 echoes back; a mismatch aborts the launch. A digest identifies a policy; it does not
prove the policy is safe.

## 5. What the boundary does not do

- `allowed_executables` authorises resolved binaries. Because Landlock `EXECUTE` is hierarchical and
  every ancestor of a path needs `EXECUTE`, a descendant-applet allowlist cannot be expressed. A
  multi-call binary such as `busybox` therefore authorises all of its applets. This is documented as
  NOT ENFORCED, and acceptance demonstrates it: `/bin/echo` (a busybox symlink) runs because
  `/bin/busybox` is authorised, while a copy at `/tmp/ac/otherbin` is denied.
- `/proc` is not granted by generated profiles. A host `/proc` bind reveals unrelated host
  processes; workloads that need `/proc/self` require an explicit narrow grant.
- Network isolation is namespace-based only. Landlock ABI 3 has no network rights, so there is no
  per-port or per-address kernel policy inside the boundary; the namespace has no route and its
  loopback is down.
- The seccomp denylist is small and documented; it is defence in depth, not the boundary.
- Diagnostics (`KERNVEIL_SANDBOX_DEBUG=1`) trace stage-2 setup to stderr and never weaken a control.

## 6. Verification summary

Measured on `6.6.87.2-microsoft-standard-WSL2`, `linux/amd64`, Landlock ABI 3:

- 25 native-kernel Go tests pass, including allowed read/write, denied sentinel read, denied write
  outside write roots, denied audit-journal read and write, no route to a host loopback listener,
  environment canary absence, `ptrace` returning `EPERM` from a real Go workload, timeout cleanup,
  rlimit enforcement, and session persistence.
- 100 sequential launches: 100 successes, 0 zombies, 0 surviving processes, 64 ms per launch
  including supervisor, 100 session records, 300 audit records with a verified hash chain.
- Mutation testing killed 5 of 5 security-control mutants after one gap was found and closed.

Details: `docs/verification/mission-03-closure-report.md`.
