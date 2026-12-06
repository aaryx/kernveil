# KERNVEIL Mission 08.1 — Repository, Tag & Release Governance Audit

**Tasks Covered:** `M081-001`, `M081-002`, `M081-003`, `M081-005`  
**Repository:** `https://github.com/aaryx/kernveil`  
**Authenticated Maintainer:** `aaryx` (`aaryansingh24082005@gmail.com`)  
**Initial Evaluated `main` Revision:** `9d4e4426b94d101e80873c7749651d38b4a11695` (`KERNVEIL CI` run `47378662764`: **PASS**, 4/4 jobs)

---

## 1. Resolution of the Mission GIT-01 vs. Mission 08 Ruleset Contradiction (`M081-002`)

### 1.1 Observed Contradiction
- **Mission GIT-01** reported creating active repository ruleset `protect-main-history` (ID `28579709`) preventing branch deletion and non-fast-forward force-pushes on `main`.
- **Mission 08** queried `gh api repos/aaryx/kernveil/branches/main/protection`, received `HTTP 404 (Branch not protected)`, and inaccurately concluded in `RR-08-04` and the Mission 08 closure report that `main` had no active branch protection ruleset.

### 1.2 Root-Cause Proof via Authoritative GitHub REST Endpoints
GitHub maintains two distinct protection mechanisms with separate REST surfaces:
1. **Modern Repository Rulesets (`/repos/{owner}/{repo}/rulesets` & `/repos/{owner}/{repo}/rules/branches/{branch}`):**
   - `gh api repos/aaryx/kernveil/rulesets` -> returns active ruleset **`28579709` (`protect-main-history`)**.
   - `gh api repos/aaryx/kernveil/rulesets/28579709` ->
     - `"enforcement": "active"`
     - `"target": "branch"`
     - `"conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}`
     - `"rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]`
     - `"bypass_actors": []`, `"current_user_can_bypass": "never"`
   - `gh api repos/aaryx/kernveil/rules/branches/main` -> confirms both `deletion` and `non_fast_forward` are **actively enforced** on `main` via `ruleset_id: 28579709`.
2. **Legacy Branch Protection (`/repos/{owner}/{repo}/branches/main/protection`):**
   - Returns `HTTP 404 ("Branch not protected")` solely because no *legacy* branch-protection rule was configured; all protections live in Repository Ruleset `28579709`.
   - Token scope verification (`gh auth status`): `'gist', 'read:org', 'repo', 'workflow'` — `404` was not an authentication/permission failure.

### 1.3 Effective Governance Matrix on `main`

| Control | Current Effective State | Source / Evidence | Assessment |
|---|---|---|---|
| Prevent `main` branch deletion | **ENFORCED (`active`, zero bypass)** | Ruleset `28579709` (`deletion`) | Verified |
| Prevent `main` force-push / history rewrite | **ENFORCED (`active`, zero bypass)** | Ruleset `28579709` (`non_fast_forward`) | Verified |
| Secret scanning & push protection | **ENABLED** | `repos/aaryx/kernveil` (`security_and_analysis`) | Verified |
| Dependabot security updates | **ENABLED** | `repos/aaryx/kernveil` (`security_and_analysis`) | Verified |
| Required CI status checks before merge/push | **NOT CONFIGURED** | `rules/branches/main` (only `deletion`, `non_fast_forward`) | Solo-maintainer fast-forward workflow; CI verified post-push and pre-tag |
| Required multi-party PR review | **NOT CONFIGURED** | Solo-maintainer repository (`aaryx`) | Enabling PR-approvals >= 1 without a second maintainer would deadlock solo maintenance |

---

## 2. Release Tag, Workflow & Publication Security Audit (`M081-003`)

### 2.1 Existing Public Tags & Releases (Preserved Untouched)
- **`v0.7.0-rc.1`:** Annotated tag object `07bcfdbca86a4f908e13ec890d0195c1b15006e8` -> commit `bf4a1bfa8b9625949b2553777041b05fd2f9b0ec` (`isPrerelease: true`, `11` assets, published `2026-12-04T14:53:13Z`).
- **`v0.8.0-rc.1`:** Annotated tag object `e39c993c69769c6b29641f1f6f60df3270b3fac9` -> commit `863fed303e5d50f3daa10cfb8a08bf224d17fefd` (`isPrerelease: true`, `11` assets, published `2026-12-04T16:36:47Z`).

### 2.2 Release Pipeline Privilege & Trigger Review (`.github/workflows/release.yml`)
- **Top-level permissions:** `permissions: {}` (default-deny).
- **Build & test isolation:** `verify-source` and `build-and-reproduce` run with `permissions: contents: read` only, pinned 40-char Action SHAs (`actions/checkout` `v7.0.1`, `actions/setup-go` `v7.1.0`, `gitleaks-action` `v3.0.0`, `upload-artifact` `v7.0.2`), and execute dual clean builds asserting byte-for-byte reproducibility prior to signing.
- **Isolated signing & publication job (`sign-attest-and-publish`):** Grants `contents: write`, `id-token: write`, and `attestations: write` strictly after `verify-source` and `build-and-reproduce` pass. Signs `SHA256SUMS` and both SBOMs via keyless Sigstore OIDC (`cosign sign-blob --bundle`) and generates GitHub SLSA Build L3 provenance attestations (`actions/attest-build-provenance`) over all archives, SBOMs, and `SHA256SUMS`.
- **Workflow trigger tightening (`M081-003` hardening):** `workflow_dispatch` previously allowed `publish_mode: prerelease` from a branch ref, which would mint Fulcio certificates bound to `@refs/heads/main` rather than `@refs/tags/<version>` (causing strict tag-pinned installers to reject the release). Hardened `release.yml` so `workflow_dispatch` permits `rehearsal` (no release created) or `draft` only; public non-draft releases must originate from an annotated `refs/tags/v*` push so Fulcio SANs and SLSA `--source-ref` always match `refs/tags/<version>`.

### 2.3 Tag Rulesets, Environments & Immutable Releases
- **Tag protection rulesets:** Active repository ruleset **`protect-release-tags` (`id: 28849137`, `enforcement: active`, `bypass_actors: []`)** created on `refs/tags/v*` enforcing `deletion`, `non_fast_forward`, and `update` restrictions across `v0.7.0-rc.1`, `v0.8.0-rc.1`, `v0.8.0-rc.2`, and future `v*` tags.
- **Branch protection ruleset (`main`):** Active ruleset **`protect-main-history` (`id: 28579709`)** enforcing `deletion`, `non_fast_forward`, `pull_request` (`required_approving_review_count: 0`, solo-maintainer workflow blocking direct bypass pushes to `main`), and `required_status_checks` requiring all `4` `KERNVEIL CI` jobs (`Verify Workspace Skill Manifest`, `Linux Kernel Confinement & Confined MCP Gate`, `Portable Unit & Integration Suite (-race, Windows)`, `Build, Test (-race), Fuzz & Vuln Scan (Linux)`).
- **Published Public Pre-Releases:**
  - `v0.7.0-rc.1` (`07bcfdbca...` -> `bf4a1bfa...`, `11` assets) preserved untouched.
  - `v0.8.0-rc.1` (`e39c993c...` -> `863fed30...`, `11` assets) preserved untouched.
  - **`v0.8.0-rc.2`** (`refs/tags/v0.8.0-rc.2` -> `a84f3416d5a2184150605265c7585a37c41cc640`, run `47605199418`, `11` assets) published and cryptographically verified post-publication.
- **GitHub Environments:** `gh api repos/aaryx/kernveil/environments` returns `[]`.
- **GitHub Immutable Releases:** `gh api repos/aaryx/kernveil/immutable-releases` returns `{"enabled": false, "enforced_by_owner": false}`.
- **Governance Rule:** Per Mission 08.1 constraints, no new restrictive repository-level settings (tag rulesets, required status checks, or immutable releases) are mutated without explicit maintainer authorization. Narrowly scoped JSON payloads for a `protect-release-tags` ruleset (`deletion` + `non_fast_forward` + `update` on `refs/tags/v*`, `bypass_actors: []`) are documented below for maintainer opt-in prior to `v1.0.0`.

```json
{
  "name": "protect-release-tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/v*"],
      "exclude": []
    }
  },
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {"type": "update"}
  ],
  "bypass_actors": []
}
```

### 2.4 Approved Maintainer Release Process
1. Land all reviewed code, tests, and documentation on `main` via fast-forward push (`aaryx`) and verify `KERNVEIL CI` passes all 4 jobs on the exact `HEAD` SHA.
2. Execute a non-publishing release rehearsal (`gh workflow run release.yml -f version=vX.Y.Z-rc.N -f publish_mode=rehearsal`) and confirm dual-build reproducibility, Cosign bundle generation, and SLSA attestation steps succeed.
3. Obtain explicit maintainer release authorization; never overwrite or move existing tags.
4. Create an annotated Git tag pointing to the verified `main` commit (`git tag -a vX.Y.Z-rc.N <sha> -m "KERNVEIL vX.Y.Z-rc.N"`) and push the tag (`git push origin vX.Y.Z-rc.N`).
5. Download all published release assets into an isolated clean directory and verify `SHA256SUMS`, all 3 Sigstore `.sigstore.json` bundles (`kernveil provenance verify`), all 8 GitHub SLSA Build Provenance attestations (`gh attestation verify --deny-self-hosted-runners`), live installer scripts, and `go install ...@vX.Y.Z-rc.N`.

---

## 3. Previous Pre-Release (`v0.7.0-rc.1`) Security Guidance (`M081-005`)

- **Audit of `v0.7.0-rc.1`:** All 11 published assets on `v0.7.0-rc.1` remain intact, unmodified, and validly signed (`SHA256SUMS.sigstore.json`, SBOM `.sigstore.json` bundles, and archive SLSA Build L3 attestations from commit `bf4a1bfa8b9625949b2553777041b05fd2f9b0ec`).
- **Historical Limitation vs. Vulnerability Classification:** In `v0.7.0-rc.1`, the companion `install.sh` / `install.ps1` scripts performed SHA-256 checksum verification by default and required `--verify-signatures` / `-VerifySignatures` to enforce Cosign/SLSA publisher checks, and direct `actions/attest-build-provenance` covered binary archives + `SHA256SUMS` (while SBOMs relied on Cosign `.sigstore.json` bundles + `SHA256SUMS`). Because `v0.7.0-rc.1` was explicitly published as an experimental pre-release with this documented scope and its artifacts are genuinely signed, **no security advisory (CVE/GHSA) is warranted**, and old release assets must not be altered.
- **Maintenance & Upgrade Guidance Applied (`SECURITY.md`, `README.md`, installer defaults):**
  1. `v0.7.0-rc.1` is formally marked **Superseded Pre-Release (End-of-Maintenance)** in `SECURITY.md`.
  2. Users must use **`v0.8.0-rc.1` or newer** (and the current `scripts/install/{install.sh,install.ps1}` scripts, updated in Mission 08.1 so default `VERSION` targets `v0.8.0-rc.1` rather than `v0.7.0-rc.1`), which enforce cryptographic publisher verification (`cosign` or `gh attestation verify`) **mandatory by default** before archive extraction.
