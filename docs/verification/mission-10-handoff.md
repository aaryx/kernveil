# Mission 10 Handoff — External Validation, Multi-Architecture Confinement & `v1.0.0` GA Qualification

Recommended next-phase roadmap once the Mission 09.1 closure PR merges into `main`:

1. **Optional Maintenance Pre-Release (`v0.8.0-rc.3`, Maintainer-Gated):**
   - If distributing Mission 09.1 fixes prior to external audit, tag an annotated `v0.8.0-rc.3` on `main` to trigger `.github/workflows/release.yml` (Cosign + SLSA provenance + CycloneDX/SPDX SBOMs).
2. **Execute Controlled External Review & Pilot Trials (Unlocks `8 / 8` External Assurance Gate):**
   - Approve and send selected drafts from [docs/security/external-review/outreach-templates.md](../security/external-review/outreach-templates.md).
   - Track every real external finding in [findings-register.md](../security/external-review/findings-register.md) with TDD regressions.
   - Collect sanitized pilot feedback using [examples/pilot/diagnostics-guide.md](../../examples/pilot/diagnostics-guide.md) and real `claude`/`cursor`/`gemini` client binaries.
3. **Bare-Metal Linux Distro & `linux/arm64` Kernel Confinement Qualification:**
   - Run `sh scripts/dev/platform-qualification/qualify-linux.sh --require-confined` on native Ubuntu 24.04 (AppArmor), Debian, and Fedora/RHEL (SELinux) hosts; document AppArmor userns profile requirements if triggered.
   - Design and benchmark `internal/sandbox` `arm64` support (`AUDIT_ARCH_AARCH64 = 0xC00000B7` + ARM64 syscall table + CI runner tests).
4. **Governance & `v1.0.0` GA Readiness Gate:**
   - Onboard at least one co-maintainer in `.github/CODEOWNERS` and raise ruleset `#28579709` `required_approving_review_count` from `0` to `>= 1`.
   - Confirm zero open `CRITICAL`/`HIGH` external audit findings before authorizing `v1.0.0`.
