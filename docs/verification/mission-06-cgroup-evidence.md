# KERNVEIL Linux Cgroups v2 Aggregate Resource Governance Evidence

**Mission:** 06 (M06-022 Cgroups v2 Governance Closure)  
**Target:** `internal/sandbox/cgroup_linux.go`, `internal/sandbox/profile.go`, `internal/sandbox/handshake_linux.go`

---

## Architecture & Fail-Closed Semantics

- **Per-Session Ephemeral Subtree (`kernveil-<sessionID>`):** When `Limits.HasCgroupPolicy()` is true (`CgroupMemoryMaxMB`, `CgroupPIDsMax`, `CgroupCPUQuotaPct`, or `RequireCgroupV2`), the supervisor validates the unified cgroup v2 hierarchy, enables required controllers in parent `cgroup.subtree_control`, creates `<parent>/kernveil-<sessionID>`, writes and read-back verifies `memory.max` + `memory.swap.max=0`, `pids.max`, and `cpu.max`.
- **Pre-ACK Attachment:** The supervisor moves `cmd.Process.Pid` into `<subcgroup>/cgroup.procs` and cross-checks `/proc/<pid>/cgroup` **before** sending the single-byte `ACK` to stage 2 — no workload instruction runs outside the cgroup boundary.
- **Zero Silent Downgrade:** Any missing controller, missing delegation permission, or invalid `cgroup_parent_path` aborts the launch with `SANDBOX_DENIED_PLATFORM` before stage 2 execs.
- **Atomic Cleanup:** After process exit/abort, supervisor triggers `<subcgroup>/cgroup.kill` (`1`) and deletes the session cgroup directory.

## Verified Evidence (`TestLinuxCgroupV2AggregateLimitsAndFailClosed`)

- **Fail-Closed Check:** Configured unavailable `cgroup_parent_path`; verified workload never executed and launch denied with `SANDBOX_DENIED_PLATFORM`.
- **Live WSL2 Kernel Enforcement (`Linux 6.6.87.2-microsoft-standard-WSL2`, `cgroup_delegated=true`):**
  - Enforced `pids.max=2`, `memory.max=67108864` (64 MiB), `memory.swap.max=0`, `cpu.max=50000 100000` (50%).
  - Confirmed `CgroupActive == true`, workload execution under all three controllers, and automatic removal of the ephemeral session cgroup after exit.
