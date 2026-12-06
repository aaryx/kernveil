# KERNVEIL Mission 08.1 — Public Release Reconciliation Matrix (`v0.8.0-rc.1`)

**Task:** `M081-004`  
**Evaluated Public Release:** `v0.8.0-rc.1` (`https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.1`)  
**Release Workflow Run:** `47376579848` (`https://github.com/aaryx/kernveil/actions/runs/47376579848`)  
**Expected Tag & Source Revision:** `refs/tags/v0.8.0-rc.1` -> commit `863fed303e5d50f3daa10cfb8a08bf224d17fefd`  
**Expected Signer / Workflow Identity:** `https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.8.0-rc.1` (OIDC Issuer `https://token.actions.githubusercontent.com`, GitHub-hosted runner)

---

## 1. Exact Eleven-Asset Inventory & Cryptographic Reconciliation

Every asset was independently downloaded into a clean temporary directory via `gh release download v0.8.0-rc.1 --repo aaryx/kernveil` and verified against:
1. **Direct SLSA v1 Build Provenance (`gh attestation verify`):** Pinned to `--repo aaryx/kernveil --signer-workflow aaryx/kernveil/.github/workflows/release.yml --source-ref refs/tags/v0.8.0-rc.1 --deny-self-hosted-runners`.
2. **Rooted Offline Sigstore Verification (`kernveil provenance verify`):** Pinned to Sigstore Public Good `trusted_root.json` (`pg-v1`), `--oidc-issuer https://token.actions.githubusercontent.com`, `--cert-san https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.8.0-rc.1`, `--source-repo https://github.com/aaryx/kernveil`, and `--require-github-hosted`.
3. **Authenticated Manifest (`SHA256SUMS`):** Verified *only after* authenticating `SHA256SUMS` via both its Sigstore OIDC bundle (`SHA256SUMS.sigstore.json`, Rekor `logIndex=4253890634`) and its direct GitHub SLSA Build Provenance attestation.

| # | Filename | Size (Bytes) | Asset SHA-256 | Asset Type | Contained Binary & Binary SHA-256 (or Target) | Signature Relationship | SLSA Attestation Relationship | Verification Result |
|---|---|---|---|---|---|---|---|---|
| 1 | `kernveil_v0.8.0-rc.1_darwin_amd64.tar.gz` | `8,106,889` | `b3e70beb6cfe9076f2990f015ee48552a0513f283eefde507c1eac7f37077f01` | Executable archive (`darwin/amd64`) | `kernveil` (`21,396,944` B, `e0e4f334077aa50fff3c59498d154093acb13a7cb11adf1256492479c4a5460f`) + `LICENSE`, `README.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md` | Listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (SLSA + signed `SHA256SUMS`) |
| 2 | `kernveil_v0.8.0-rc.1_darwin_arm64.tar.gz` | `7,510,793` | `d75964adf06bebcac1b472d023d89dd18d76d50822240e8aa480689534220de9` | Executable archive (`darwin/arm64`) | `kernveil` (`20,011,458` B, `9f35cd08fa46f231947dad3aca9af88f750ca77dc40e3ecf096fb5c156443dda`) + docs/license | Listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (SLSA + signed `SHA256SUMS`) |
| 3 | `kernveil_v0.8.0-rc.1_linux_amd64.tar.gz` | `7,967,441` | `aa8fd75cf396c8c9f0ca4e908a9b09422fd97c04b32d6a395afce69f8f21d492` | Executable archive (`linux/amd64`) | `kernveil` (`20,971,644` B, `3c242ea212c839599a0bbc9d3544aea4f351a1ad0e4483d9de13d65fbeda6d0b`) + docs/license | Listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (SLSA + signed `SHA256SUMS`) |
| 4 | `kernveil_v0.8.0-rc.1_linux_arm64.tar.gz` | `7,168,787` | `e527fcc19f0e28710778653aad8e58fc3f8338a4e364c35c3aa8363f7ffa7a8b` | Executable archive (`linux/arm64`) | `kernveil` (`19,398,780` B, `cf522bcf753c51f48160096d86ea8fb5c189cca3c4a93fcc324c38f471365181`) + docs/license | Listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (SLSA + signed `SHA256SUMS`) |
| 5 | `kernveil_v0.8.0-rc.1_windows_amd64.zip` | `8,445,533` | `e43e625401fbca528bfec352a7e85627191951feb28880a482ef1916d4808a77` | Executable archive (`windows/amd64`) | `kernveil.exe` (`21,430,784` B, `f39763aea65b69524ccaf347de7c49af90055a862deefc89fbf2790cd331cea2`, verified `commit=863fed303e5d50f3daa10cfb8a08bf224d17fefd`) + docs/license | Listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (SLSA + signed `SHA256SUMS` + live `install.ps1`) |
| 6 | `kernveil_v0.8.0-rc.1_source.sbom.cdx.json` | `999,623` | `c9704d1ac7edf0aaa768e0a5f8f3561535e195243dd4a242d69b7065390893f7` | CycloneDX source SBOM | Source module graph at `863fed303e5d50f3daa10cfb8a08bf224d17fefd` | Signed directly by Asset #7 (`cdx.json.sigstore.json`) AND listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (Rooted Sigstore + SLSA + signed `SHA256SUMS`) |
| 7 | `kernveil_v0.8.0-rc.1_source.sbom.cdx.json.sigstore.json` | `10,027` | `3a2d7b8b0f76ad957a4d5a17873568a1d58e8f2b2d4ad9cc0331d7ec321e98ef` | Sigstore OIDC bundle (v0.3) | Signs Asset #6 (`sha256:c9704d1ac7ed...`, Rekor `logIndex=4253890823`, `integratedTime=1796402198`) | Self-contained Fulcio leaf + SCT + Rekor inclusion proof | N/A (verification bundle for Asset #6) | **VERIFIED** (`PROVENANCE_VERIFIED_TRUSTED_SIGNER` against `pg-v1`) |
| 8 | `kernveil_v0.8.0-rc.1_source.sbom.spdx.json` | `1,548,714` | `59a574ddd7634c00b0bb910cdd10c8fd65aa3a3f1d74bbde8e3540c913d7ece3` | SPDX 2.3 source SBOM | Source module graph at `863fed303e5d50f3daa10cfb8a08bf224d17fefd` | Signed directly by Asset #9 (`spdx.json.sigstore.json`) AND listed in signed `SHA256SUMS` | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (Rooted Sigstore + SLSA + signed `SHA256SUMS`) |
| 9 | `kernveil_v0.8.0-rc.1_source.sbom.spdx.json.sigstore.json` | `10,331` | `f3fb02318b26ba1ef3e07e81f14b87624d3679968fba62fa5dcb1c9c3d8a0caa` | Sigstore OIDC bundle (v0.3) | Signs Asset #8 (`sha256:59a574ddd763...`, Rekor `logIndex=4253890936`, `integratedTime=1796402199`) | Self-contained Fulcio leaf + SCT + Rekor inclusion proof | N/A (verification bundle for Asset #8) | **VERIFIED** (`PROVENANCE_VERIFIED_TRUSTED_SIGNER` against `pg-v1`) |
| 10 | `SHA256SUMS` | `748` | `7523eba9360b5f81fb1692c4d982e0c79e4752059ce7cea3ee19e59aa0d9a61a` | Checksum manifest (`7` entries) | Binds SHA-256 digests of Assets #1–#6 and #8 | Signed directly by Asset #11 (`SHA256SUMS.sigstore.json`) | Direct SLSA v1 Build L3 attestation (`release.yml@refs/tags/v0.8.0-rc.1`, GitHub-hosted) | **VERIFIED** (Rooted Sigstore + SLSA; all 7 member digests matched) |
| 11 | `SHA256SUMS.sigstore.json` | `10,171` | `2637c84902c8a469ce47938f14fefeab2b4d18cefee849074f8857f2ad0a656c` | Sigstore OIDC bundle (v0.3) | Signs Asset #10 (`sha256:7523eba9360b...`, Rekor `logIndex=4253890634`, `integratedTime=1796402197`) | Self-contained Fulcio leaf + SCT + Rekor inclusion proof | N/A (verification bundle for Asset #10) | **VERIFIED** (`PROVENANCE_VERIFIED_TRUSTED_SIGNER` against `pg-v1`) |

---

## 2. Archive Safety & Identical Companion Documentation Check

- All 5 platform archives contain strictly relative member paths under `<stem>/` with zero `..` segments, zero absolute paths, zero symlinks, and identical SHA-256 hashes across all 5 archives for `LICENSE` (`31a8ce2c...`), `README.md` (`1e72ec84...`), `SECURITY.md` (`a2869376...`), and `THIRD_PARTY_NOTICES.md` (`5e509e73...`).
- Extracted `windows/amd64` `kernveil.exe version --json` confirmed exact build metadata: `"version": "v0.8.0-rc.1"`, `"commit": "863fed303e5d50f3daa10cfb8a08bf224d17fefd"`, `"channel": "rc"`, `"build_status": "pre-release"`, `"go_version": "go1.27.4"`, `"runtime_ai_ml_deps": false`.

---

## 3. Published Mission 08.1 Pre-Release (`v0.8.0-rc.2`) Post-Publication Verification

Following maintainer authorization (`a84f3416d5a2184150605265c7585a37c41cc640`, `KERNVEIL CI` `47602000209` `PASS` across all `4` jobs, and non-publishing `KERNVEIL Release` rehearsal `47602000395` `PASS`), annotated tag `v0.8.0-rc.2` was pushed and published by `KERNVEIL Release` run `47605199418` (`2026-12-06T03:55:53Z`, `isPrerelease: true`, `11` assets):

- **Preservation of Prior Tags:** `v0.7.0-rc.1` (`11` assets, `2026-12-04T14:53:13Z`) and `v0.8.0-rc.1` (`11` assets, `2026-12-04T16:36:47Z`) remain untouched.
- **Asset Checksums (`SHA256SUMS`):** `7 / 7` matched (`kernveil_v0.8.0-rc.2_{darwin_amd64,darwin_arm64,linux_amd64,linux_arm64}.tar.gz`, `windows_amd64.zip`, `source.sbom.cdx.json`, `source.sbom.spdx.json`).
- **GitHub SLSA Build Provenance (`gh attestation verify`):** **`8 / 8`** non-bundle assets (`5` platform archives + `SHA256SUMS` + both CycloneDX & SPDX source SBOMs) passed `--signer-workflow aaryx/kernveil/.github/workflows/release.yml --source-ref refs/tags/v0.8.0-rc.2 --deny-self-hosted-runners`.
- **Rooted Sigstore Verification (`kernveil provenance verify` against `pg-v1`):** **`3 / 3`** bundles (`SHA256SUMS.sigstore.json`, `kernveil_v0.8.0-rc.2_source.sbom.cdx.json.sigstore.json`, `kernveil_v0.8.0-rc.2_source.sbom.spdx.json.sigstore.json`) returned `PROVENANCE_VERIFIED_TRUSTED_SIGNER`.
- **Live Installers:** `scripts/install/install.ps1 -Version v0.8.0-rc.2` verified SLSA + `SHA256SUMS` (`kernveil version --json` -> `version=v0.8.0-rc.2`, `commit=a84f3416d5a2184150605265c7585a37c41cc640`, `channel=rc`, `build_status=pre-release`); clean-dir `GOPROXY=direct go install github.com/aaryx/kernveil/cmd/kernveil@v0.8.0-rc.2` succeeded on `go1.27.4`.
