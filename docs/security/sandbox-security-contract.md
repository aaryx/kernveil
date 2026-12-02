# Sandbox Security Contract

This contract states what KERNVEIL guarantees when it reports `CONFINED`, what it explicitly does
not guarantee, and how a caller can tell the difference. It is normative for the CLI, the API and
the audit journal.

## 1. Guarantee

A launch reported as `CONFINED` with `state=COMPLETED` or a workload exit code means all of the
following were true at the moment the workload executed, on `linux/amd64`:

1. The workload ran in new user, pid, mount, network, ipc and uts namespaces that all differ from the
   supervisor's (kernel namespace inodes compared by the supervisor).
2. Landlock was active with a ruleset derived from the profile, so filesystem access outside granted
   read roots, write roots, read files, write files and exec roots was denied by the kernel.
3. The workload had no effective capabilities (`CapEff=0` read from `/proc/<pid>/status` by the
   supervisor), `NoNewPrivs=1`, and `Seccomp=2`.
4. The environment was exactly the profile's fixed values plus allowlisted host variables.
5. `RLIMIT_*` values from the profile were applied.
6. A `pre_dispatch_audit` record was durably appended before dispatch, and the launch was recorded
   with the profile digest.

If any of these cannot be established, the launch is refused. It is never reported as `CONFINED`.

## 2. Refusal semantics

| Situation | Result |
| --- | --- |
| Platform without a kernel backend (Windows, macOS, Linux without Landlock) | exit `2`, `SANDBOX_PLATFORM_UNSUPPORTED` |
| Profile invalid, unknown/duplicate key, permissive shape | exit `2`, `SANDBOX_PROFILE_INVALID` |
| Executable not in `allowed_executables` | exit `3`, denied before any dispatch |
| Audit journal unwritable / not durable | exit `3`, refused before dispatch |
| Landlock ruleset, seccomp, rlimit or namespace setup failure | exit `4`, `SANDBOX_CONFINEMENT_FAILED`, workload never exec'd |
| Attestation mismatch (capabilities, seccomp mode, namespace inode, digest) | exit `4`, `SANDBOX_ATTESTATION_FAILED` |
| Audit chain verification failure | exit `4` |
| Workload itself fails | its own exit code; the session still records boundary evidence |

There is no path where a partial boundary is reported as success, and no flag that downgrades
`CONFINED` to observation.

## 3. Explicit non-guarantees

- **Not a safety proof.** A permitted action is permitted; the contract does not claim a workload is
  benign. Digests and signatures are identifiers, not safety verdicts.
- **Not a universal rollback.** Writes into a granted root are real writes. Nothing restores them.
- **Not kernel integrity.** A kernel vulnerability, a compromised kernel module or a malicious root
  defeats the boundary.
- **Not an applet allowlist.** `allowed_executables` authorises resolved binaries. A multi-call
  binary authorises its applets; paths resolving to an authorised object are executable.
- **Not a network policy engine.** Isolation is the absence of a network namespace configuration;
  there is no per-address or per-port kernel policy inside the boundary.
- **Not `/proc` isolation.** `/proc` is not granted by generated profiles; workloads needing it must
  be granted it explicitly, and that grant exposes whatever that mount contains.
- **Not full defence against a same-uid host attacker.** The hash chain is internal consistency, not
  an external anchor.

## 4. Evidence the caller receives

Each launch returns a session record containing: session id, state, reason code, profile name and
digest, requested executable, exit code and signal, duration, supervisor/workload pids, leftover
process count, cleanup status, kernel release, and boundary evidence (Landlock ABI, seccomp mode and
denied syscall list, `no_new_privs`, `CapEff`, namespace inodes, denied probes, environment keys).

`kernveil session inspect` reads the same record. `kernveil audit verify` re-walks the journal hash
chain. Neither is a safety verdict.

## 5. Profile requirements

A valid profile must declare all thirteen mandatory controls, must not grant `/` as a root, must not
grant a credential directory (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config`,
`.password-store`, `.npmrc`, `.netrc`, `.git-credentials`) as a root, must not overlap writable roots
with the audit journal or session state directory, must list absolute existing executables that
resolve inside an exec root, and must express environment access as an allowlist. Profile generation
additionally refuses the user's home directory as a workspace or writable root. Validation happens
before any kernel call and is identity-free, so the confined stage 2 accepts exactly what the
supervisor accepted.

## 6. Platform matrix

| Platform | `CONFINED` | Behaviour |
| --- | --- | --- |
| `linux/amd64` with Landlock ABI ≥ 3 | available | enforced, attested, audited |
| `linux/amd64` without Landlock/namespaces | unavailable | exit `2`, explicit missing-control list |
| `linux/arm64` | not implemented | exit `2` (builds, no backend) |
| `windows/amd64` | unavailable | exit `2`, "no silent downgrade to GATEWAY/MONITOR" |
| `darwin/arm64` | unavailable | exit `2` |

`kernveil sandbox doctor` reports the measured capability set for the current host so a caller can
see *why* a platform is refused.


---

## Mission 03.1 Hardening Additions (`0.3.1-mission03.1`)

- **Streaming Interactive Confinement (`StartConfined`):** Added supervised non-blocking pipe mode alongside blocking `Launch`, enforcing full two-phase boundary attestation (`verifyBoundaryEvidence` checking supervisor-assigned `SessionID`, `ProfileDigest`, `Executable`, `Uid`, and `/proc/<pid>/status` + namespaces) before exposing stdin/stdout streams to `runtimeexec` or `gateway`.
- **Full Segment & Protected Root Refusal:** `rejectsSensitiveRoot` checks every path segment (`.ssh`, `.aws`, `.gnupg`, etc.) plus `/root`, blocks wholesale `/proc` and `/sys` grants, blocks `write_files` inside `exec_roots`, and uses `pathsOverlap` across all `ViolatesProtectedPath` checks.
- **HostContext Separation (`internal/sandbox/hostcontext.go`):** `ResolveHostContext` binds trusted `os/user` identity and refuses `HomeDir` exposure or protected directory overlaps across manual and generated profiles.
- **CLI Integration Enforcement:** `proxy --profile`, `tools list|inspect --profile`, and `install apply --profile` fail closed (`ExitUsageOrConfig`) whenever `CONFINED` mode is unsupported or invalid; no silent downgrade to `ModeUnconfined`.
