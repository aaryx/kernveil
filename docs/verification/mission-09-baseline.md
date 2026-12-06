# KERNVEIL Mission 09 — Verified Baseline Snapshot (`234ed1c`)

**Generated:** `2026-12-06`  
**Verified Base Commit:** `234ed1cfae8920ff737cbdb734e6ad8e0f0810e8` (`main` prior to Mission 09)  
**Active Working Branch:** `feature/mission-09-production-qualification`  
**Published Pre-Release Tag Verified on GitHub:** `v0.8.0-rc.2` (`https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.2`)  
**Previous Published Tags (Preserved Untouched):** `v0.7.0-rc.1`, `v0.8.0-rc.1`

---

## 1. Repository & Governance State (Verified Live)

| Control / Resource | Observed State | Evidence Source |
|---|---|---|
| Remote Repository | `https://github.com/aaryx/kernveil` (`public`, default branch `main`) | `gh api repos/aaryx/kernveil` |
| Authenticated Owner | `aaryx <aaryansingh24082005@gmail.com>` (`gist`, `read:org`, `repo`, `workflow`) | `gh auth status`, `git config` |
| Secret Scanning & Push Protection | `enabled` | `gh api repos/aaryx/kernveil` |
| Dependabot Security Updates | `enabled` | `gh api repos/aaryx/kernveil` |
| Ruleset `28579709` (`protect-main-history`) | `active` on `refs/heads/main`: `deletion`, `non_fast_forward`, `pull_request` (`required_approving_review_count: 0`), strict `required_status_checks` (all 4 `KERNVEIL CI` jobs), `bypass_actors: []` | `gh api repos/aaryx/kernveil/rulesets` |
| Ruleset `28849137` (`protect-release-tags`) | `active` on `refs/tags/v*`: `deletion`, `non_fast_forward`, `update`, `bypass_actors: []` | `gh api repos/aaryx/kernveil/rulesets` |
| Latest Remote `KERNVEIL CI` on `main` | Run `47605982222` on `234ed1c` — `completed` / `success` | `gh run list` |
| Latest Remote `KERNVEIL Release` (`v0.8.0-rc.2`) | Run `47605199418` on `a84f341` — `completed` / `success` | `gh run list` |

---

## 2. Fresh Mission 09 Baseline Execution Results (on `234ed1c`)

Every check below was re-executed cleanly at Mission 09 startup (never copied purely from prior reports):

| Verification Gate | Command / Scope | Observed Result |
|---|---|---|
| **Skill Integrity Manifest** | `powershell -NoProfile -File scripts\skills\verify.ps1` | **`PASS`** (`20` skills, `45` files) |
| **Skill Utility Self-Tests** | `powershell -NoProfile -File scripts\skills\test-utilities.ps1` | **`PASS`** (`32 / 32` passed, `0` failed) |
| **Central Skills Library Parity** | SHA-256 comparison of `D:\Project\Skills` vs [central-library-baseline.json](../skills/central-library-baseline.json) | **`PASS`** (`2,185` files, `0` mismatches) |
| **Windows Verification Suite** | `powershell -NoProfile -File scripts\dev\verify.ps1` (`go1.27.4`, cross-builds `linux`/`darwin`/`windows` `amd64`, `-race`, `-coverpkg`, `govulncheck`) | **`PASS`** (`45 / 45` Go test packages `-race`, `85.0%` aggregate statement coverage, `0` vulns) |
| **Linux Kernel Enforcement Suite (WSL2)** | `powershell -NoProfile -File scripts\dev\verify-linux.ps1` on WSL2 `6.6.87.2-microsoft-standard-WSL2` (`Landlock ABI 3`, `6` namespaces, `cgroup v2 delegated=true`) | **`PASS`** (`ALL LINUX KERNEL GATES PASSED`) |
| **Linux Vulnerability Scan** | `GOOS=linux GOARCH=amd64 .tools\bin\govulncheck.exe ./...` | **`PASS`** (`No vulnerabilities found.`) |
| **Static Security Analysis** | `.tools\bin\gosec.exe -quiet -exclude=G101,G103,G204,G304,G401,G505 ./cmd/... ./internal/...` | **`PASS`** (`exit 0`) |
| **CI Workflow Linting** | `.tools\bin\actionlint.exe -no-color` | **`PASS`** (`exit 0`) |

---

## 3. Baseline Scope & Known Pre-Existing Gaps Entering Mission 09

1. **Architecture & Dependencies (`go.mod`):**
   - `go 1.27.0` (`toolchain` `go1.27.4`), `CGO_ENABLED=0` for production binaries.
   - `2` direct dependencies (`github.com/sigstore/sigstore-go v1.4.1`, `google.golang.org/protobuf v1.36.12`), `68` compiled external modules (`322` MVS graph entries), **`0` ML/LLM/embedding/vector-DB runtime packages**.
2. **Active Open Residual Risks from [residual-risk-register.md](../security/residual-risk-register.md):**
   - `RR-08-01` (**MEDIUM-HIGH**): `CONFINED` kernel isolation is implemented and verified only on `linux/amd64` (WSL2 `6.6.87.2-microsoft-standard-WSL2` + CI `ubuntu-latest`); `linux/arm64`, bare-metal Linux distributions (`SELinux`/`AppArmor`), `darwin/*`, and `windows/*` kernel confinement remain unverified / unsupported (`ExitUsageOrConfig = 2`).
   - `RR-08-02` (**MEDIUM**): Software-only key custody (`0600` files without TPM/HSM/DPAPI hardware sealing).
   - `RR-08-03` (**MEDIUM**): No independent external third-party security audit completed yet.
   - `RR-08-06` (**LOW**): Streamable HTTP MCP transport deferred ([ADR-0024](../adr/ADR-0024-streamable-http-deferral-and-m08-contract.md)); legacy MCP `2024-11-05` opt-in only; offline verifier bootstrap documented for air-gapped hosts.
3. **Minor Baseline Observations Queued for Phase B/C/G Triage:**
   - `internal/buildinfo/buildinfo.go` still carries `DefaultDevVersion = "v0.8.0-rc.1-dev"` on `234ed1c` (after `v0.8.0-rc.2` pre-release publication).
   - Native bare-metal Linux distros (Ubuntu/Debian/Fedora/SELinux), native Apple Silicon / `linux/arm64` execution, live third-party AI client runs, and independent third-party review remain outside automated Windows+WSL2 CI coverage and must be tested or flagged honestly without fabrication.
