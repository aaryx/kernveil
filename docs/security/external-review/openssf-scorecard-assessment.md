# KERNVEIL OpenSSF Scorecard, Best Practices & Standards Maturity Assessment (`Task 31`)

**Evaluated Baseline:** `feature/mission-09-production-qualification` (branched from `main` `234ed1c` / `v0.8.0-rc.2`)  
**Evaluation Method:** Direct manual inspection of live repository files, `.github/workflows/{ci,release}.yml`, `.github/dependabot.yml`, `SECURITY.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `go.mod`/`go.sum`, and live GitHub repository rulesets (`protect-main-history` `#28579709`, `protect-release-tags` `#28849137`).  
**Honest Disclosure:** No automated `ossf/scorecard` CLI run or `ossf/scorecard-action` workflow has been executed yet against the remote repository, and no OpenSSF Best Practices badge application has been submitted yet. Every check below states exactly what is enforced locally/on GitHub vs what remains unexecuted or missing.

---

## 1. OpenSSF Scorecard Check-by-Check Evaluation (Empirical Status)

| Scorecard Check | Current Empirical Posture | Observed Evidence | Honest Gap / Remediation |
|---|---|---|---|
| **Binary-Artifacts** | Strong | `0` compiled executables/archives checked into git; `.artifacts/` & `.tools/` are gitignored; release tarballs/zips are built from source in GitHub Actions. | Run automated `scorecard` CLI after PR merge to confirm `10/10`. |
| **Branch-Protection** | Strong (Partial Quorum Gap) | Active GitHub rulesets `protect-main-history` (`28579709`: PR required + 4 required `KERNVEIL CI` checks + blocks deletion/non-fast-forward) and `protect-release-tags` (`28849137`: `refs/tags/v*`). | `required_approving_review_count` is currently `0` (`single-maintainer` repo; multi-reviewer approval quorum not yet available). |
| **CI-Tests** | Strong | `KERNVEIL CI` ([ci.yml](../../../.github/workflows/ci.yml)) runs `go test -race -count=1 ./...` across Linux and Windows plus dedicated Linux kernel Landlock/seccomp/cgroup/real-pip/npm gates on every PR & push to `main`. | Add `linux/arm64` hardware/emulated CI runner before promoting ARM64 runtime claims. |
| **CII-Best-Practices** | Missing / Not Submitted | OpenSSF Best Practices badge criteria are mostly implemented in docs/tests (`SECURITY.md`, reproducible builds, fuzzing, static scanners), but not yet registered. | Register project on `bestpractices.coreinfrastructure.org` once external review & multi-platform pilot stabilize. |
| **Code-Review** | Partial | Pull request gate enforced on `main`; single maintainer (`aaryx`). | Independent external reviewers / second maintainer approval needed prior to `v1.0.0`. |
| **Contributors** | Single Maintainer | Repository authored and maintained by `aaryx` (`bus factor = 1`). | Onboard independent co-maintainer(s) before GA governance claims. |
| **Dangerous-Workflow** | Strong | `actionlint v1.7.12` passes (`0` issues); workflows avoid unescaped `${{ }}` shell interpolation in `run:` scripts and separate `pull_request` CI from `release.yml`. | None observed. |
| **Dependency-Update-Tool** | Strong | [.github/dependabot.yml](../../../.github/dependabot.yml) configures weekly automated PRs for both `github-actions` and `gomod`. | Enable automated dependency PR CI triage workflow when contributor base grows. |
| **Fuzzing** | Strong | `36` Go native `Fuzz*` targets across packages (`7.04M+` runs in Mission 09 local campaign, `0` crashes) + 23 targets run in every `KERNVEIL CI` PR via `go test -fuzztime=10s`. | Optionally register with OSS-Fuzz if adopted more broadly post-GA. |
| **License** | Strong | Apache-2.0 (`LICENSE` at repo root) + [THIRD_PARTY_NOTICES.md](../../../THIRD_PARTY_NOTICES.md). | Maintain machine-readable license audit on dependency bumps (`68` compiled external modules). |
| **Maintained** | Strong | Regular engineering missions, defect closures, and signed pre-releases (`v0.7.0-rc.1`, `v0.8.0-rc.1`, `v0.8.0-rc.2`). | Automated `scorecard` periodic run not yet scheduled in CI. |
| **Packaging** | Strong | `cmd/kernveil-release` deterministic cross-builds tested in `release.yml` (`CGO_ENABLED=0 -trimpath`, dual-build byte-for-byte digest comparison, `SHA256SUMS`). | Re-verify reproducible archive equality after tag push when maintainers mint next pre-release. |
| **Pinned-Dependencies** | Strong | 100% of external GitHub Actions in `ci.yml` (`checkout`, `setup-go`, `gitleaks-action`) and `release.yml` (`checkout`, `setup-go`, `upload-artifact`, `download-artifact`, `cosign-installer`, `attest-build-provenance`) are pinned to full 40-char commit SHAs, plus `go.sum` & `-mod=readonly` / `go mod verify`. | Add digest-pinned base tool installation if CI expands container/VM provisioning. |
| **SAST** | Strong | `govulncheck v1.10.0 -scan=symbol`, `gosec v2.30.0` (with strict `G104` enabled), `actionlint v1.7.12`, and `gitleaks v3.0.0` run on every CI build. | Consider adding `ossf/scorecard-action` or SARIF CodeQL upload for GitHub Security tab visibility. |
| **Security-Policy** | Strong | [SECURITY.md](../../../SECURITY.md) defines Private Vulnerability Reporting channels, disclosure guidelines, supported versions, and non-claims. | Confirm GitHub Private Vulnerability Reporting toggle remains enabled in repo Security settings. |
| **Signed-Releases** | Strong | Every `v0.8.0-rc.2` tarball/zip/SBOM/`SHA256SUMS` carries keyless Sigstore Cosign bundles and GitHub SLSA Build Provenance L3 attestations verified against `aaryx/kernveil/.github/workflows/release.yml`. | Hardware/HSM-backed offline signing key not required while keyless OIDC + SLSA L3 remain enforced, though optional offline PGP/minisign mirror could aid air-gapped hosts. |
| **Token-Permissions** | Strong (Minor Improvement Available) | `release.yml` declares top-level `permissions: {}` with minimal job-level scopes (`contents: write`, `id-token: write`, `attestations: write` isolated to publish job); `ci.yml` declares `permissions: { contents: read }`. | Set explicit `persist-credentials: false` on `actions/checkout` steps in `ci.yml` & `release.yml` to minimize `GITHUB_TOKEN` persistence inside step runners. |
| **Vulnerabilities** | Strong | `govulncheck v1.10.0 -scan=symbol ./...` reports `No vulnerabilities found` on both `windows/amd64` and `linux/amd64`; GitHub Dependabot alerts active. | Periodically cross-check `osv-scanner` offline DB against `kernveil-compiled-deps.*.json` SBOMs. |

---

## 2. SLSA, NIST SSDF, OWASP & Supply-Chain Governance Summary

Detailed framework control mappings remain maintained in [docs/security/standards-control-mapping.md](../standards-control-mapping.md) (`v0.8.0-rc.2`), aligned with Mission 09 threat re-evaluations in [mission-09-security-landscape.md](../../research/mission-09-security-landscape.md):
- **SLSA v1.0–v1.2:** Verified L3 build provenance attestations (`actions/attest-build-provenance@v4`) + dual-build reproducibility on published release assets; offline runtime provenance verification via `sigstore-go@v1.4.1` and signed `TrustRootStore` (`InitRootWithUpdater`, `UpdateRootSigned`).
- **NIST SSDF (`SP 800-218`):** `PO.3` (fail-closed schemas, tool trust & skill integrity), `PS.1` (SHA-pinned CI, `CGO_ENABLED=0`, `safefs` atomic/locked storage), `PW.4/PW.7/PW.8` (strict review, 50/50 security mutations, 36 fuzzers, `-race`), `RV.1` (adversarial register & transparent `findings-register.md`).
- **OWASP MCP / Agentic Top 10:** Deterministic default-deny authorization, schema/null coercion closure (`D-09-01`), interrupted claim tracking (`D-09-02`), catalog drift invalidation (`CATALOG_STALE`), SSRF dial firewall, offline installer hardening, and Linux `CONFINED` kernel isolation.

---

## 3. Concrete Blockers Preventing Full Open-Source GA Scorecard Certification

1. **Automated CI Execution Missing:** Neither `ossf/scorecard-action` nor a local `scorecard` CLI snapshot has been executed yet against `https://github.com/aaryx/kernveil` (Scorecard score is therefore **NOT REPORTED** quantitatively rather than estimated).
2. **Multi-Maintainer Quorum Missing:** `required_approving_review_count == 0` (`Code-Review` & `Contributors` limited to 1 maintainer).
3. **CII / OpenSSF Best Practices Badge Unregistered:** Must be submitted post-Mission 09 once external review engagement opens.
4. **Independent Third-Party Security Audit Pending (`RR-08-03`):** Tracked in [findings-register.md](findings-register.md) (`PENDING EXTERNAL AUDIT`).
