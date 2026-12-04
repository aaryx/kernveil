# Trusted Verifier & Bootstrap Contract (`M08-005`)

**Scope:** How operators safely acquire and trust the bootstrap verification tools (`cosign` / `gh` CLI) **before** installing `kernveil` for the first time, plus how installed `kernveil` verifies third-party runtime package provenance without trusting untrusted download origins.

## 1. The Bootstrap Paradox & Prohibitions

You cannot prove authenticity of a `kernveil` release binary by downloading a verification binary from the **same unauthenticated channel** you are verifying.

- Install scripts (`scripts/install/install.sh` and `scripts/install/install.ps1`) **never** auto-download `cosign`, `gh`, or unpinned binaries during installation.
- Install scripts **never** disable TLS certificate verification or accept arbitrary environment-injected paths from confined agent workloads.
- Official release installs **fail closed by default** unless either `cosign` (`v2.x`/`v3.x`) or GitHub CLI `gh` (`>= 2.49` with `attestation verify`) is already present through a trusted host/OS mechanism and passes strict publisher identity checks.

## 2. Trusted Verifier Acquisition Channels

| Verifier | Recommended Host Acquisition | Integrity / Identity Anchor | Supported Verification Mode |
|---|---|---|---|
| **GitHub CLI (`gh`)** | OS vendor repository (`winget install --id GitHub.cli`, `brew install gh`, `apt`/`dnf` official signed repo) or signed release | OS package-manager signature + `--repo aaryx/kernveil --signer-workflow aaryx/kernveil/.github/workflows/release.yml --source-ref refs/tags/<ver> --deny-self-hosted-runners` | Online GitHub Attestations API or offline `--bundle` (GitHub-trusted TUF/Sigstore roots embedded in `gh`) |
| **Sigstore Cosign (`cosign`)** | OS package repo (`brew install cosign`, `winget`) or signed GitHub Release verified against Sigstore/OIDC docs (`https://docs.sigstore.dev`) | Upstream package signature + `--certificate-identity-regexp '^https://github\.com/aaryx/kernveil/\.github/workflows/release\.yml@refs/tags/<ver>$' --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'` | `SHA256SUMS.sigstore.json` (verifies offline via embedded Sigstore public-good TUF root when `--offline=true` or online with Rekor/Fulcio bundles) |
| **Go Source Toolchain (`go install`)** | Official `go.dev/dl` signed/SHA-256 verified Go `1.27.4+` toolchain | HTTPS + `sum.golang.org` transparent checksum database (`GOSUMDB`) | `go install github.com/aaryx/kernveil/cmd/kernveil@<tag>` (source transparency; does not attach GitHub Release binary Cosign signatures) |

## 3. Verifier Lifecycle Rules

1. **Updates & Version Pinning:** In CI (`release.yml`), Cosign is acquired strictly via SHA-pinned `sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab` (`v4.1.4`). On developer workstations, OS package-manager upgrades maintain TLS/CA/TUF root freshness.
2. **Offline Verification:** Download `kernveil_<ver>_<os>_<arch>.tar.gz`/`.zip`, `SHA256SUMS`, `SHA256SUMS.sigstore.json`, and an exported GitHub attestation `.jsonl` bundle on an online machine, transfer via clean media, and run `gh attestation verify ... --bundle ...` or `cosign verify-blob --offline ... --bundle SHA256SUMS.sigstore.json SHA256SUMS`.
3. **Revocation & Retirement:** If a release tag or workflow OIDC identity is compromised, mark the release retired/yanked in release notes, update `SECURITY.md`, publish a new signed patch tag (`vX.Y.Z` / `-rc.N`), and never overwrite historical tags.
