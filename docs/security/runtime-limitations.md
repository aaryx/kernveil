# KERNVEIL Runtime Limitations & Non-Claims (Mission 03.1)

This document records verified security boundaries and explicit non-guarantees for `0.3.1-mission03.1`.

1. **Linux Confinement Platform Scope:** `CONFINED` mode (`Landlock >= 3`, namespaces, seccomp-BPF, capability drop, rlimits) executes solely on `linux/amd64`. Windows (`windows/amd64`) and macOS (`darwin/*`) fail closed (`ExitUsageOrConfig = 2`, explicit error `"no silent downgrade"`). Conventional bare-metal/VM distribution-kernel execution remains **`NOT RUN`**; Linux evidence comes exclusively from WSL2 `docker-desktop` kernel `6.6.87.2-microsoft-standard-WSL2`.
2. **Real `pip` and `npm` Runtime Execution:** `docker-desktop` contains no Python/pip or native Linux Node/npm (host npm uses Windows interop). Therefore real offline confined `pip install` and `npm ci` runs are **`NOT RUN`**. Confined installer mediation (`internal/installer` `ConfinedRunner` / `Mediator`) is verified on Linux using controlled synthetic binaries (`TestMediator_RealConfinedRunnerOnLinux`).
3. **Network Isolation:** Namespace-only isolation (`CLONE_NEWNET` with loopback down and no route). No per-domain, per-IP, or per-port egress proxy exists inside `CONFINED` mode.
4. **Resource Governance:** Per-process `RLIMIT_*` limits are enforced (`CPU`, `AS`, `NOFILE`, `NPROC`, `FSIZE`, `CORE=0`). Aggregate cgroup v2 process-tree memory/CPU quotas are not yet applied (`CgroupDelegated` is only probed in `sandbox doctor`).
5. **Executable & Script Scope:** Authorizing a multi-call binary authorizes sibling applets; authorizing an interpreter does not verify arbitrary script files loaded after startup beyond Landlock read-root boundaries.
6. **Audit Chain Anchor:** The local SHA-256 hash-chained JSONL journal detects post-hoc partial tampering or sequence gaps from genesis, not wholesale chain rewrites by an attacker holding write access to the journal file without an external checkpoint.
7. **Deterministic Zero-AI Guarantee:** KERNVEIL contains zero runtime ML, LLM, embedding, vector database, or inference dependencies.
