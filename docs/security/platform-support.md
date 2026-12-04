# KERNVEIL Platform Support & Confinement Boundaries

KERNVEIL preserves one non-negotiable invariant across every platform binary: **requested OS confinement never silently downgrades to userspace mediation.**

## Support Matrix

| Platform | Security Tier | MCP Gateway (`GATEWAY` / `MONITOR`) | Supply-Chain Firewall & Offline Mediation | Audit / Identity / Approval / Recovery | Kernel Confinement (`CONFINED`) |
|---|---|---|---|---|---|
| `linux/amd64` (`>= 5.13` kernel, Landlock ABI >= 3, unprivileged userns, seccomp, cgroup v2 delegation) | **Full Enforcement Tier** | Yes | Yes (`pip` / `npm` + confined child) | Yes | **Yes** (Namespaces + Landlock + seccomp-BPF + rlimits + optional cgroup v2) |
| `linux/arm64` | **Portable Mediation Tier** | Yes | Yes (userspace mediation; confined `--profile` refuses) | Yes | **No** (Fail-closed `ExitUsageOrConfig = 2`) |
| `darwin/amd64`, `darwin/arm64` | **Portable Mediation Tier** | Yes | Yes (userspace mediation; confined `--profile` refuses) | Yes | **No** (Fail-closed `ExitUsageOrConfig = 2`) |
| `windows/amd64` | **Portable Mediation Tier** | Yes | Yes (`pip` / `npm` offline cache staging; confined `--profile` refuses) | Yes (Win32 `LockFileEx` advisory journal/store locks) | **No** (Fail-closed `ExitUsageOrConfig = 2`) |

## Diagnostic Inspection

Operators can verify live platform capabilities at any time with:

```bash
kernveil version --json
kernveil doctor --json
kernveil sandbox doctor --json
```

If `confined_supported` (or `confined_mode_ready`) is `false`, any `kernveil run`, `kernveil proxy --profile`, `kernveil tools ... --profile`, or `kernveil install apply --profile` invocation requiring OS confinement exits with code `2` before launching child processes.
