# Resource Confinement Contract

Enforcement: `setrlimit` in stage 2 before `exec`, values read back and verified, plus supervisor
timeout/process-group kill. Verified on `6.6.87.2-microsoft-standard-WSL2`.

## 1. Limits applied

| Profile field | rlimit | Effect |
| --- | --- | --- |
| `limits.max_cpu_seconds` | `RLIMIT_CPU` | `SIGXCPU`/`SIGKILL` on overrun |
| `limits.max_address_space_mb` | `RLIMIT_AS` | allocation failure beyond the ceiling |
| `limits.max_open_files` | `RLIMIT_NOFILE` | fd exhaustion at the ceiling |
| `limits.max_processes` | `RLIMIT_NPROC` | fork/thread ceiling for the mapped uid |
| `limits.max_file_size_mb` | `RLIMIT_FSIZE` | `SIGXFSZ` / truncated write |
| (fixed) | `RLIMIT_CORE=0` | no core dumps from the workload |
| `timeout_seconds` | supervisor timer | process group killed, session records timeout |

The applied values are re-read with `getrlimit` and compared; a mismatch aborts the launch
(`exit 4`), because a silently ignored limit would be a false claim.

## 2. Guaranteed properties

- An oversized write is truncated at the limit. Measured: with `RLIMIT_FSIZE=1 MiB`, an 8 MiB `dd`
  produced a 1 MiB file and the workload was terminated by the kernel as expected.
- A workload that exceeds `timeout_seconds` is killed with its process group; the session records the
  timeout reason and `leftover_processes=0` (measured).
- `RLIMIT_CORE=0` prevents the workload from producing core dumps that could contain secrets.
- Limits cannot be raised by the workload: raising a hard limit requires `CAP_SYS_RESOURCE`, and the
  workload has `CapEff=0`.

## 3. Not guaranteed

- **Aggregate cgroup accounting.** cgroup v2 is present and delegated on the measured host, but no
  cgroup policy or memory/CPU controller is applied. Limits are per-process rlimits, not a group
  budget; a workload with `NPROC` headroom can still consume host CPU up to its own limits.
- **Disk quota.** `RLIMIT_FSIZE` bounds each file, not total bytes written across many files.
- **Memory across forks.** `RLIMIT_AS` is per-process; the sum over a process tree can exceed it.
- **Fairness between concurrent launches.** `RLIMIT_NPROC` is per-uid and the mapped uid is shared, so
  concurrent confined launches contend for the same process budget.

## 4. Verification points

- `TestResourceLimitFileSizeEnforced` — `RLIMIT_FSIZE` truncation measured.
- `TestTimeoutTerminatesWorkloadAndCleansUp` — timeout kill, cleanup, leftover count 0.
- `TestLaunchEstablishesAttestedBoundary` — limits verified after set (attestation includes rlimit
  confirmation).
- Mutation `M3` (pass empty limits) is killed by the resource test.
