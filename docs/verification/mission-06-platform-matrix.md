# Mission 06 Cross-Platform Support & Verification Matrix (`M06-039`)

**Mission Version:** `0.6.0-mission06`

| Capability / Control Domain | `linux/amd64` (Native / WSL2 `6.6.87.2`) | `windows/amd64` | `darwin/arm64` / `linux/arm64` | Enforcement Verdict |
|---|---|---|---|---|
| **CLI, Policy, Schema, Audit v4, Keyring, Approvals, Snapshots, Recovery (`GATEWAY`/`MONITOR`)** | **Verified PASS** (`verify-linux.ps1`) | **Verified PASS** (`verify.ps1`, `-race`, `72.7%` cov) | **Cross-compiled cleanly** (`go build`) | Portable across OSes (`runtime NOT RUN` on macOS/ARM64 hardware) |
| **MCP Stdio Proxy + `CATALOG_STALE` Fail-Closed + Capabilities** | **Verified PASS** (`TestConfinedMCPGateway_EndToEnd`) | **Verified PASS** (`gateway`, `tests/integration`) | Cross-build `PASS` | Production-ready in `GATEWAY`; `CONFINED` Linux `amd64` only |
| **Linux 6 Namespaces + Landlock ABI >= 3 + `seccomp-bpf` (`io_uring` & modern mount denied) + `no_new_privs` + `FD_CLOEXEC`** | **Verified PASS** (`docker-desktop` WSL2 + GitHub Ubuntu CI) | **Fail-Closed Refusal (`exit 2`)** (`TestJourneyG`) | **Fail-Closed Refusal (`exit 2`)** | Real OS confinement implemented for `linux/amd64` only |
| **Linux Cgroups v2 Aggregate Budgets (`memory.max`, `pids.max`, `cpu.max`, `cgroup.kill`)** | **Verified PASS** (`TestLinuxCgroupV2AggregateLimitsAndFailClosed` + `delegated=true`) | **Fail-Closed Refusal (`exit 2`)** | Fail-Closed | Enforced when controllers delegated; refuses cleanly otherwise |
| **Supply-Chain Firewall + Deterministic Typosquatting + `netguard` SSRF Defense** | **Verified PASS** | **Verified PASS** | Cross-build `PASS` | Pure Go stdlib zero-ML/LLM |
| **Real Offline Installer (`pip --no-index --require-hashes`, `npm ci --offline --ignore-scripts`)** | Unit/confined ELF runner `PASS` (`docker-desktop`); full `pip3`+`npm` wired in Ubuntu CI | **Verified PASS** (`pip 26.2.1`, `npm 11.11.0`) | `NOT RUN` | Offline staging re-verifies SHA-256/SHA-512 blobs prior to staging |
| **Streamable HTTP MCP Transport / Native Windows JobObject / macOS Seatbelt / HSM** | Not implemented (`ADR-0020`) | Not implemented | Not implemented | Out of scope for `0.6.0-mission06` (Mission 07+ candidate) |
