# ADR-0015: Secure Execution Runtime Boundary

- Status: accepted (Mission 03)
- Date: 2026-12-02
- Supersedes: nothing; extends ADR-0001 (Go baseline, zero dependencies)

## Context

KERNVEIL declared a `CONFINED` mode that did nothing. Mission 03 must implement a real,
kernel-enforced runtime for filesystem, process, network, secret and resource containment, on a
product with zero runtime dependencies, deterministic fail-closed behaviour, and no silent downgrade.

Options considered:

- **A. Delegated sandbox** (bubblewrap, firejail, nsjail, container runtime). Fast to adopt, but adds an
  unvetted binary to the trusted base, makes enforcement version-dependent, and moves the attestation
  outside KERNVEIL's trust boundary.
- **B. Raw kernel syscalls in Go** (Landlock + namespaces + seccomp + rlimits). More code, but every
  privilege-relevant call is in-repo, auditable and testable on a real kernel; no new dependency.
- **C. Mediation only** (path checks, command filters, environment scrubbing). Not confinement; would
  require KERNVEIL to claim something untrue about subprocesses.

## Decision

Adopt **B**: implement the boundary directly on `linux/amd64` using Landlock (ABI ≥ 3) for the
filesystem, six namespaces for process/network/mount/ipc/uts/user isolation, credential drop to one
unprivileged uid, `no_new_privs`, a small documented seccomp denylist as defence in depth, and
rlimits. Refuse `CONFINED` everywhere else with exit `2` and an explicit missing-control list.

Supporting decisions:

1. **Two-phase handshake.** Stage 2 applies controls, self-probes, and reports evidence; the
   supervisor independently attests from `/proc` and only then sends a single ACK. The workload never
   executes before attestation. Neither side's report is trusted alone.
2. **Strict profile schema.** Unknown and duplicate keys rejected; all thirteen mandatory controls
   required; permissive shapes (`/` root, credential directories, home directory, overlapping
   audit/state paths) refused at validation time.
3. **Canonical digest.** The profile digest recorded in the audit journal is stable across
   encode/decode; a mismatch aborts the launch.
4. **Network via namespace only.** Landlock ABI 3 has no network rights; no in-boundary policy engine
   is claimed. `network` stays `disabled`-only in schema 1.
5. **Explicit limitation over false precision.** `allowed_executables` authorises resolved binaries;
   applet-level restrictions are impossible with hierarchical `EXECUTE` and are documented as NOT
   ENFORCED rather than approximated.

## Consequences

Positive:

- Enforcement is measured, not asserted: 25 native-kernel tests, mutation-killed controls, endurance
  and acceptance evidence.
- No new runtime dependency; the project's zero-dependency constraint holds.
- Fail-closed is uniform: unsupported platform, invalid profile, unwritable audit, failed setup and
  failed attestation all refuse before the workload runs.

Negative / accepted:

- Linux-only; Windows and macOS get an explicit refusal, so the product's cross-platform story is
  "gateway/monitor everywhere, confinement on Linux".
- The trusted computing base now includes a meaningful amount of `unsafe`-adjacent syscall code that
  must be maintained as Landlock ABIs evolve.
- Some desirable properties (applet allowlists, `/proc` isolation, in-boundary network policy) are
  explicitly absent, which constrains what Mission 04 can promise without new work.
- Verification currently rests on a WSL2 kernel; a distribution kernel and a real package manager run
  remain open items.
