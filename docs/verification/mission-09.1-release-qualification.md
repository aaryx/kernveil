# KERNVEIL Mission 09.1 — Release Qualification Assessment (`Task 21`)

Evaluates release engineering, artifact reproducibility, published `v0.8.0-rc.2` integrity, future `v0.8.0-rc.3` readiness, and mandatory `v1.0.0` GA blockers. **No new release tag (`v0.8.0-rc.3` or `v1.0.0`) was created or published in this mission.**

---

## 1. Qualified Separation of Readiness Tiers

| Tier | Current Status | Observed Verification Evidence | Remaining Blocker (if any) |
|---|---|---|---|
| **1. Release Pipeline & Artifact Reproducibility** | **READY / PASS** | Local dual clean `cmd/kernveil-release` builds (`v0.8.0-rc.3-rehearsal`, `commit=8230af0`, `epoch=1796538073`) produced byte-identical `SHA256SUMS` across all `5` targets (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `REPRODUCIBLE_DUAL_BUILD=PASS`, `task-7867`). `.github/workflows/release.yml` validated with `actionlint v1.7.12` (`exit 0`) and hardened with `persist-credentials: false`. | None for pipeline mechanics |
| **2. Live Published Pre-Release (`v0.8.0-rc.2`)** | **VERIFIED INTACT** | `gh release view v0.8.0-rc.2` confirms `isPrerelease: true`, `11` assets (`publishedAt: 2026-12-06T03:55:53Z`). Both `scripts/install/install.ps1` (`windows_amd64`) and host `gh attestation verify` (`linux_amd64`) authenticated SLSA build provenance (`aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.8.0-rc.2`, `--deny-self-hosted-runners`) and SHA-256 checksums (`task-7664`). | None for published RC integrity |
| **3. Next Pre-Release Candidate (`v0.8.0-rc.3` Readiness)** | **QUALIFIED FOR MAINTAINER CUT (UPON EXPLICIT AUTHORIZATION)** | After Mission 09.1 PR merges cleanly into `main` with `4/4` green CI checks, a maintainer can tag `v0.8.0-rc.3` if desired to ship `TmpSubdir` symlink containment, unified `--help` UX, `.gitattributes`, `.github/CODEOWNERS`, and `qualify-linux.sh`. | Requires explicit maintainer tag-push decision |
| **4. Independent Security Audit Readiness** | **HANDOFF READY** | External review package (`README.md`, `reproduction-guide.md`, `findings-register.md`, `outreach-templates.md`, `mission-09.1-openssf-assessment.md`, `77/77` canonical mutants, `35`/`44` triaged `gosec` findings) is complete and internally consistent. | **Audit itself not yet executed (`PENDING EXTERNAL AUDIT`)** |
| **5. Stable `v1.0.0` GA Release Readiness** | **BLOCKED (DO NOT PUBLISH)** | Requires closing real external prerequisites rather than local engineering work alone. | (a) Independent external security audit completion & remediation closure; (b) bare-metal Linux distro verification (`Ubuntu`/AppArmor, `Debian`, `Fedora`/SELinux); (c) explicit maintainer quorum policy (`required_approving_review_count >= 1`) or co-maintainer onboarding; (d) clear statement or backend closure for `linux/arm64` / macOS `CONFINED` bounds. |
