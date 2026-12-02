# Sandbox Backend (`linux/amd64`)

Scope: how the Linux backend is implemented, why it is built from raw syscalls, and what each file
owns. It is the implementer-facing companion to
`docs/architecture/secure-execution-runtime.md` and `docs/security/sandbox-security-contract.md`.

## 1. Shape of the backend

```
internal/sandbox/
  profile.go            strict model, validation, canonical digest, environment construction
  builtin.go            builtin "strict-offline" profile generator, canonical encoder
  states.go             session states and reason codes (single source of truth)
  capabilities.go       platform-neutral capability report type
  capabilities_linux.go real probes: Landlock ABI, seccomp, no_new_privs, namespaces, cgroup v2
  unsupported.go        fail-closed stubs for non-Linux platforms
  launcher_linux.go     Prepare, resolveExecutable, Launch, session recording
  handshake_linux.go    clone + pipes, evidence decode, attestation, audit append
  stage2_linux.go       stage-2 setup, self-probes, rlimit application, exec
  landlock_linux.go     raw Landlock syscalls and access masks
  seccomp_linux.go      seccomp-BPF denylist v1, no_new_privs, mode probe
  session.go            session records: write, load, list, update, ownership, stop
```

No external Go module is used. The backend is `syscall` + `/proc` only, which preserves the project's
zero-runtime-dependency constraint and keeps the trusted computing base inside the repository.

## 2. Why not bubblewrap / a helper runtime

- An external sandbox binary adds a dependency the project cannot vet, pin or audit at this scope,
  and its version would silently determine enforcement behaviour.
- The raw syscalls are small and measurable; every privilege-relevant call is in this package and is
  covered by a test on a real kernel.
- The two-phase handshake needs in-process control of the child's pre-exec state; delegating that to
  a third-party helper would move attestation outside the trust boundary.

## 3. Landlock specifics

- `landlock_create_ruleset` is called once with every ABI-known right handled, so anything not
  granted is denied by the kernel rather than left out of the ruleset.
- Rules are added per path with `O_PATH` (`0x200000`) so a rule can reference a directory the
  confined process cannot itself read.
- Access masks are least privilege:
  - read roots: `READ_FILE`, `READ_DIR` only. `TRUNCATE` is deliberately excluded (a read root can
    never lose data).
  - write roots: `WRITE_FILE`, `READ_FILE`, `READ_DIR`, `MAKE_*`, `REMOVE_*`, `REFER`, `TRUNCATE`,
    never `EXECUTE` (a workload cannot write a file and then execute it).
  - exec roots: `READ_FILE`, `READ_DIR`, `EXECUTE`, never `WRITE_FILE` or `TRUNCATE`.
  - single-file grants use file-scoped masks; directory-only rights on a file make the rule fail.
- Path traversal requires `EXECUTE` on each ancestor from `/`; the backend grants `EXECUTE` only on
  `/` and the ancestors of authorised executables. A directory-level `EXECUTE` alone is insufficient
  (measured), which is why the ancestor walk exists.

## 4. Seccomp specifics

`ApplySeccompDenylistV1` installs a single filter:

```
load arch; jeq AUDIT_ARCH_X86_64 ? next : KILL
load nr; jeq <denied> … (per syscall)
ALLOW  (fall-through target)
ERRNO|EPERM (last)
```

The first version of this program put `ALLOW` after the `ERRNO` return, so every syscall fell into
the deny branch (`EPERM` for everything, observed as `SIGTRAP` in workloads). The layout above is the
fixed form; it is tested by launching a real Go workload that calls `ptrace` and observing `EPERM`
while every other call in the workload succeeds.

## 5. Clone flags and identity

`CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNS|CLONE_NEWNET|CLONE_NEWIPC|CLONE_NEWUTS` via
`SysProcAttr.Cloneflags`, with a single-entry uid/gid map to the invoking (unprivileged) uid and
`UidMappings`/`GidMappingsEnableSetgroups=false`. Inside, the workload is uid 0 of its own user
namespace, which maps to one unprivileged host uid; `/proc/<pid>/status` must report
`CapEff=0000000000000000`. Host files created by a workload are therefore owned by the mapped uid,
which acceptance shows as `65534 65534`.

`Pdeathsig` and `Setpgid` are set so a supervisor death or timeout kills the workload group; the
supervisor reaps, then counts `/proc` entries in the workload's pid namespace to record
`leftover_processes`.

## 6. Adding a platform

`unsupported.go` is the template: every entry point returns `SANDBOX_PLATFORM_UNSUPPORTED` and the
CLI exits `2`. A platform backend must supply real kernel enforcement for filesystem, process,
network, secret and resource domains; mediation or path checks in Go do not qualify.
