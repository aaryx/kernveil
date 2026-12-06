# KERNVEIL Mission 09.1 — OpenSSF Scorecard & Maintainer Governance Assessment (`Tasks 10–11`)

Evaluates `github.com/aaryx/kernveil` against OpenSSF Scorecard checks, OpenSSF Best Practices criteria, and multi-maintainer repository readiness based solely on verified repository files, workflow definitions, and live GitHub API state.

> [!NOTE]
> The standalone `scorecard` CLI binary is not installed in this Windows workspace. No fabricated numeric Scorecard total is claimed here; external reviewers can run the exact CLI command in §4 once published.

## 1. Repository Controls Verified via GitHub API & Files

| Control / Check | Current State | Evidence / Path | Assessment |
|---|---|---|---|
| **Branch Protection (`protect-main-history`, Ruleset `#28579709`)** | Active on `main`: blocks direct deletion & non-fast-forward pushes, requires PR + linear history (`no merge-bypass` observed in PR #3 merge), enforces `4` strict status checks | GitHub Rulesets API + PR `#3` merge evidence (`8230af0`) | **STRONG** (`required_approving_review_count=0` reflects current solo maintainer status) |
| **Tag Protection (`protect-release-tags`, Ruleset `#28849137`)** | Active on `refs/tags/v*`: prevents tag deletion or rewrite | GitHub Rulesets API | **STRONG** |
| **Private Vulnerability Reporting & `SECURITY.md`** | `private-vulnerability-reporting` API reports `enabled: true`; `SECURITY.md` defines private disclosure, boundaries, and limits | GitHub API + [SECURITY.md](../../../SECURITY.md) | **STRONG** |
| **Secret Scanning & Push Protection** | `secret_scanning: enabled`, `secret_scanning_push_protection: enabled`, plus CI `gitleaks-action@v3.0.0` | GitHub repo `security_and_analysis` + [.github/workflows/ci.yml](../../../.github/workflows/ci.yml) | **STRONG** |
| **Pinned Dependencies (Actions & Go)** | All GitHub Actions pinned to 40-char commit SHAs across `ci.yml` and `release.yml`; `go.sum` + `go mod verify` enforced | [.github/workflows/ci.yml](../../../.github/workflows/ci.yml), [.github/workflows/release.yml](../../../.github/workflows/release.yml) | **STRONG** |
| **Least-Privilege Token Permissions (`Token-Permissions`)** | `ci.yml` top-level `contents: read`; `release.yml` top-level `{}` with per-job scoping (`contents/id-token/attestations: write` isolated strictly to `sign-attest-and-publish`); **hardened in Mission 09.1 with `persist-credentials: false` on all 7 `actions/checkout` steps** | [.github/workflows/ci.yml](../../../.github/workflows/ci.yml), [.github/workflows/release.yml](../../../.github/workflows/release.yml), verified via `actionlint v1.7.12` (`exit 0`) | **STRONG** |
| **Dependabot Alerts & Updates** | `.github/dependabot.yml` configured weekly for `github-actions` and `gomod`; `dependabot_security_updates: enabled` | [.github/dependabot.yml](../../../.github/dependabot.yml) + GitHub API | **STRONG** |
| **Issue / PR Templates & `CODEOWNERS`** | Structured YAML bug/feature templates (blank issues disabled; private security advisory link configured), security-focused PR checklist, and **Mission 09.1 added [CODEOWNERS](../../../.github/CODEOWNERS)** | [.github/CODEOWNERS](../../../.github/CODEOWNERS), [.github/PULL_REQUEST_TEMPLATE.md](../../../.github/PULL_REQUEST_TEMPLATE.md), [.github/ISSUE_TEMPLATE/config.yml](../../../.github/ISSUE_TEMPLATE/config.yml) | **STRONG** |
| **Signed Releases, SBOMs & SLSA v1.x** | Dual-clean reproducible builds verified in `release.yml` + CycloneDX/SPDX SBOMs + Cosign OIDC bundles + `actions/attest-build-provenance` | [.github/workflows/release.yml](../../../.github/workflows/release.yml) + live `v0.8.0-rc.2` verification | **STRONG** |
| **SAST & Vulnerability Scanning (`SAST`, `Vulnerabilities`)** | `go vet`, `govulncheck v1.10.0`, `gosec v2.30.0`, `actionlint v1.7.12` gated in CI | [.github/workflows/ci.yml](../../../.github/workflows/ci.yml) + [mission-09.1-scanner-assurance.md](../../verification/mission-09.1-scanner-assurance.md) | **STRONG** |
| **Peer Code Review & Bus Factor (`Code-Review`, `Maintainers`)** | Single maintainer (`aaryx`), `required_approving_review_count=0`, `0` independent external human PR approvals to date | Ruleset `#28579709` + commit/PR history | **OPEN / STRUCTURAL LIMIT** (honest pre-v1.0 constraint) |

## 2. Explicit Trade-Off on `ossf/scorecard-action`

We evaluated adding `ossf/scorecard-action` directly to GitHub Actions and **deliberately declined** to enable it right now because uploading SARIF results grants `security-events: write` and `id-token: write` to CI purely to optimize an automated badge score. KERNVEIL preserves minimal token permissions (`contents: read` on CI), and independent evaluators can inspect Scorecard offline without expanding workflow permissions.

## 3. OpenSSF Best Practices & Multi-Maintainer Transition Plan

1. **Pre-v1.0 (Current):** Solo maintainer (`aaryx`) enforces linear PR history via `protect-main-history`, strict 4-job CI gates, `CODEOWNERS` accountability, and private GitHub Security Advisories.
2. **External Pilot Onboarding (Before GA):**
   - Invite at least 1–2 external security/Systems Go contributors into GitHub Collaborators or co-maintainers via [CONTRIBUTING.md](../../../CONTRIBUTING.md).
   - Update `.github/CODEOWNERS` so `/internal/sandbox/`, `/internal/provenance/`, `/internal/gateway/`, `/.github/`, and `/scripts/install/` list at least two reviewers.
   - Raise ruleset `#28579709` `required_approving_review_count` from `0` to `>= 1` (`dismiss_stale_reviews_on_push: true`, `require_code_owner_review: true`).
3. **GA Release Qualification (`v1.0.0` prerequisite):** Complete third-party security review closure ([README.md](README.md) & [mission-09.1-release-qualification.md](../../verification/mission-09.1-release-qualification.md)), achieve independent reviewer quorum on `main`, and optionally register an OpenSSF Best Practices badge at `passing` level once public maintainer governance milestones are active.

## 4. Independent Scorecard Reproduction Command

```bash
scorecard --repo=github.com/aaryx/kernveil --show-details
```
