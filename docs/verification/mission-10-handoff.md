# Mission 10 Handoff — External Validation Checklist & `v1.0.0` GA Gate (`Mission 09.2`)

Internal engineering, hardening, CLI polish, and pre-release qualification for `KERNVEIL` are **frozen** (`feature freeze` declared at Mission 09.2 closure). Remaining milestones require external reviewers, bare-metal hardware, live client binaries, or explicit maintainer authorization.

---

## 1. Concise External Validation Checklist

| # | Track | Entry Point & Exact Reproduction Command / Artifact | Acceptance Signal for Mission 10 / `v1.0.0` | Current Honest Status |
|---:|---|---|---|---|
| 1 | **Independent Go Security Review** | [external-review/README.md](../security/external-review/README.md), [reproduction-guide.md](../security/external-review/reproduction-guide.md), [findings-register.md](../security/external-review/findings-register.md) | Third-party code/crypto/SSRF/recovery review completed; every `CRITICAL`/`HIGH` finding fixed with TDD regression and verified closed | **PENDING EXTERNAL AUDIT** (`0 / 8`) |
| 2 | **Linux Confinement Review** | `internal/sandbox/`, [reproduction-guide.md](../security/external-review/reproduction-guide.md) §4 | Independent kernel systems auditor challenges `stage1`/`stage2` handshake, Landlock ABI `>=3`, seccomp `AUDIT_ARCH_X86_64`, `HostContext`, and symlink containment (`D-09-05`, `TmpSubdir`) | **PENDING EXTERNAL AUDIT** |
| 3 | **Native `linux/amd64` Distro Testing** | `sh scripts/dev/platform-qualification/qualify-linux.sh --require-confined --out /tmp/platform.json` | Bare-metal Debian 12/13, Ubuntu 24.04 LTS, Fedora/RHEL 9 pass `6/6` probes with `overall_status: PASS` | **NOT TESTED ON BARE METAL** (WSL2 & CI `ubuntu-latest` pass) |
| 4 | **Native `linux/arm64` Testing** | `sh scripts/dev/platform-qualification/qualify-linux.sh --out /tmp/arm64.json` ([native-platform-handoff.md](mission-09.1-native-platform-handoff.md)) | Confirm `unsupported_fail_closed: PASS` on current `unsupported.go`, or implement & natively benchmark dedicated `AUDIT_ARCH_AARCH64` backend | **NOT TESTED ON HARDWARE** (`arm64` cross-build `PASS`) |
| 5 | **AppArmor & SELinux Compatibility** | [qualify-linux.sh](../../scripts/dev/platform-qualification/qualify-linux.sh) (`apparmor` & `selinux` telemetry fields) | Verify confined spawn under Ubuntu `apparmor_restrict_unprivileged_userns=1` and Fedora/RHEL enforcing SELinux; document any required AppArmor profile | **NOT TESTED** |
| 6 | **Live MCP Client Interactive Sessions** | `examples/clients/`, [mission-09-client-matrix.md](../compatibility/mission-09-client-matrix.md) | Run non-synthetic interactive sessions in real Claude Code/Desktop, Cursor, Gemini CLI, and Codex CLI (`codex` TOML verified offline via `codex mcp list --json`) | **NOT TESTED** (`claude`/`cursor`/`gemini` binaries & billable turns unrun) |
| 7 | **External Developer Pilots** | [examples/pilot/README.md](../../examples/pilot/README.md), [diagnostics-guide.md](../../examples/pilot/diagnostics-guide.md), [outreach-templates.md](../security/external-review/outreach-templates.md) (`DRAFT ONLY`) | Opt-in external teams execute zero-telemetry pilot & return structured sanitized feedback | **PENDING AUTHORIZATION** (drafts not sent) |
| 8 | **Independent Release Qualification** | [verify-release.md](../user-guides/verify-release.md), [v0.8.0-rc.3-release-notes.md](v0.8.0-rc.3-release-notes.md), [rc3-release-closure-report.md](rc3-release-closure-report.md), `cosign verify-blob` & `gh attestation verify` | Third-party verifier reproduces dual build from signed `v0.8.0-rc.3` tag (`c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`) & validates Cosign + SLSA v1.x provenance + CycloneDX/SPDX SBOMs offline (`scorecard --repo=github.com/aaryx/kernveil`) | **PENDING EXTERNAL VALIDATION** (`v0.8.0-rc.3` published via `47768772304` & verified in `rc3-release-closure-report.md`; independent third-party reproduction open) |

---

## 2. Maintainer Governance & `v1.0.0` GA Prerequisite Path

1. **Published `v0.8.0-rc.3` Baseline:** Tagged at [`c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`](https://github.com/aaryx/kernveil/commit/c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9) via `KERNVEIL Release` run [`47768772304`](https://github.com/aaryx/kernveil/actions/runs/47768772304) with installer/doc defaults updated via PR [`#6`](https://github.com/aaryx/kernveil/pull/6) prior to tagging (closure details in [rc3-release-closure-report.md](rc3-release-closure-report.md)).
2. **Co-Maintainer & Quorum Activation:** Add `>= 1` independent co-maintainer to [.github/CODEOWNERS](../../.github/CODEOWNERS) and raise ruleset `#28579709` (`protect-main-history`) `required_approving_review_count` from `0` to `>= 1`.
3. **GA Sign-Off (`v1.0.0`):** Close all tracks `1–8` above honestly prior to cutting a non-RC stable release.
