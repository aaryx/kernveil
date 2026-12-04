# Release Verification Security Contract

**Applies To:** Official KERNVEIL releases and pre-releases distributed from `https://github.com/aaryx/kernveil/releases` and source installers `scripts/install/install.sh` / `scripts/install/install.ps1`.

## Mandatory Guarantees (Updated Mission 08)

1. **Secure-by-Default Publisher Authentication (`M08-004`, `M08-005`):**
   - `install.sh` and `install.ps1` **require cryptographic publisher verification BEFORE trusting `SHA256SUMS`, extracting archives, or replacing any installed binary**.
   - Supported default authenticators:
     - `cosign verify-blob` on `SHA256SUMS.sigstore.json` bound strictly to `--certificate-identity-regexp '^https://github\.com/aaryx/kernveil/\.github/workflows/release\.yml@refs/tags/<VERSION>$'` and OIDC issuer `https://token.actions.githubusercontent.com` (with optional `--trusted-root` offline mode), OR
     - `gh attestation verify` enforcing `--repo aaryx/kernveil --signer-workflow aaryx/kernveil/.github/workflows/release.yml --source-ref refs/tags/<VERSION> --deny-self-hosted-runners` (online API or offline `--bundle`).
   - If neither verified tool is available on the host or authentication fails, the installer **exits non-zero without touching destination binaries** (no silent fallback to checksum-only).
   - Remote HTTPS URLs disallow unauthenticated installation (`--insecure-local-dev-unauthenticated` / `-UnsafeLocalDevUnauthenticated` is strictly restricted to `--local-dir` CI pre-upload rehearsal with an explicit warning).
2. **Pre-Extraction Integrity & Archive Member Safety:**
   - Verified `SHA256SUMS` must contain exactly one valid lowercase 64-hex digest for the target archive matching the local SHA-256 hash.
   - Installers inspect all `.tar.gz` / `.zip` entries to reject `/`, `\`, `..`, `:`, and symlinks before extraction.
3. **Existing State & Installation Preservation:**
   - Any failed verification, interrupted extraction, or self-check refusal leaves any pre-existing executable untouched.
   - Upgrades and `--uninstall` never delete `~/.kernveil` audit journals, Ed25519 keyrings, approval stores, trust stores, or workspace snapshots.

## Explicit Limitations

- Official Cosign & GitHub SLSA attestations apply to artifacts published by `.github/workflows/release.yml` on `https://github.com/aaryx/kernveil/releases`; local `go install` relies on Go's HTTPS + `sum.golang.org` source transparency instead of binary release signatures.
- Package managers (`brew`, `winget`, `scoop`, `apt`, `rpm`) and OCI container images remain deferred unless explicitly authorized.
