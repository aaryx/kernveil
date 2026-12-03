# Mission 07 Handoff (`0.6.0-mission06` Baseline)

## 1. Delivered in Mission 06 (`0.6.0-mission06`)
- **Security Assurance & Defect Closure (`D-06-01` .. `D-06-06` + `stage2` `FD_CLOEXEC` fix):** Closed stale MCP catalog dispatch gap (`CATALOG_STALE`), strict `--offline` / `--no-index` / symlink-swap installer enforcement, pure-Go SSRF & DNS-rebinding guard (`internal/netguard`), extended `dangerousEnv` / `blockedEnvPrefixes`, seccomp denial of `io_uring_*` & modern mount APIs, and `markInheritedFDsCloseOnExec` fixing FD inheritance safely alongside Go netpoll.
- **Capability Closure:**
  - Real offline `pip` wheelhouse & `npm` `_cacache` staging (`internal/installer/staging.go`) + verified real `pip`/`npm` end-to-end execution tests.
  - Deterministic zero-ML/LLM typosquatting & visual confusable detection (`internal/typosquat`, wired into `supplychain` & `supplypolicy`).
  - SLSA v1.x & PEP 740 bundle unwrapping + fail-closed `StatusUnsupported` on unrooted Fulcio/CTFE material (`internal/provenance/bundles.go`).
  - Linux cgroups v2 aggregate session budgets (`memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`, `cgroup.kill`) with fail-closed `SANDBOX_DENIED_PLATFORM` (`internal/sandbox/cgroup_linux.go`).
  - Multi-client configuration examples (`examples/clients/`) and Streamable HTTP ADR ([ADR-0020](../adr/ADR-0020-streamable-http-feasibility.md)).
- **Engineering Excellence:** Resolved `internal/approval` O(N^2) queue scan bottleneck, ran `32/32` fuzz targets cleanly, killed `7/7` security enforcement mutants, validated `gosec v2.30.0`, `govulncheck v1.1.4`, `actionlint v1.7.12`, and `GOCOVERDIR` subprocess coverage (`83.3%` `cmd/kernveil`), and hardened `.github/workflows/ci.yml`.

## 2. Recommended Mission 07 Scope
1. **Release Packaging & Signed Artifacts (GoReleaser / Cosign / SLSA v1 Provenance):** Tagged binary builds (`v0.7.0`), reproducible builds (`-trimpath`), SBOM attachments, and automated checksum signing.
2. **Streamable HTTP MCP Transport (`Origin` / `Host` Rebinding + `Mcp-Session-Id`):** Execute [ADR-0020](../adr/ADR-0020-streamable-http-feasibility.md) incrementally behind explicit loopback/bearer auth defaults.
3. **Full Sigstore Trusted-Root Bundle Verification (`Fulcio` + `Rekor` + `CTLog`):** Integrate embedded TUF/trusted-root offline verification without relaxing fail-closed defaults or adding bloated external dependencies.
4. **Incremental `os.Root` Migration (`gosec G304` Closure) & Interactive Operator Approval TUI/Webhook:** Convert remaining direct `os.Open`/`os.ReadFile` call sites to `os.OpenRoot` where path-scoped.
5. **macOS / Windows OS-Native Sandbox Evaluation (Optional):** Assess feasibility of Windows AppContainer/JobObjects or macOS sandbox profiles while maintaining fail-closed contracts.
