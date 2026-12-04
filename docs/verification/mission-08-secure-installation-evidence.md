# Mission 08 Secure-by-Default Installation Evidence (`M08-004`)

**Target Installers:** [scripts/install/install.sh](../../scripts/install/install.sh) (`POSIX /bin/sh`) and [scripts/install/install.ps1](../../scripts/install/install.ps1) (`Windows PowerShell 5.1+`)

## 1. Security-by-Default Verification Sequence

1. Reject non-HTTPS download URLs (`https://` mandatory for remote assets).
2. Enforce exact tag format (`vX.Y.Z[-label]`, zero traversal/slash characters).
3. Download `SHA256SUMS` and target archive into an isolated temp staging directory (`existing installed binary untouched`).
4. **Authenticate publisher BEFORE trusting `SHA256SUMS` or extracting archive:**
   - **Path A (Cosign):** Download `SHA256SUMS.sigstore.json` and run `cosign verify-blob` bound strictly to `--certificate-identity-regexp '^https://github\.com/aaryx/kernveil/\.github/workflows/release\.yml@refs/tags/<VERSION>$'` and `--certificate-oidc-issuer 'https://token.actions.githubusercontent.com'` (supports optional `--trusted-root` + `--offline=true`).
   - **Path B (GitHub SLSA Build Provenance):** Run `gh attestation verify` against `--repo aaryx/kernveil --signer-workflow aaryx/kernveil/.github/workflows/release.yml --source-ref refs/tags/<VERSION> --deny-self-hosted-runners` (supports offline `--bundle`).
   - **Fail Closed by Default:** If neither authenticator succeeds or neither verifier CLI (`cosign`/`gh`) is installed, exit non-zero before touching `SHA256SUMS` or the archive. No silent fallback to checksum-only verification.
5. Verify exact lowercase 64-hex `SHA256SUMS` entry matches downloaded archive SHA-256.
6. Inspect every `.tar.gz` / `.zip` member path to reject `/`, `\`, `..`, `:`, and symlinks before extracting.
7. Extract only the single expected executable, execute `kernveil version --json` self-check, and atomically stage/replace destination executable.
8. **Unauthenticated Escape Hatch Isolation:** `--insecure-local-dev-unauthenticated` / `-UnsafeLocalDevUnauthenticated` is strictly disallowed for remote HTTPS URLs and requires `--local-dir` / `-LocalDir` with explicit warning banner (intended exclusively for CI pre-release smoke tests prior to OIDC release upload).

## 2. Observed Positive, Negative & State Preservation Matrix (`v0.7.0-rc.1`)

| Scenario | Platform / Installer | Expected Behavior | Observed Result |
|---|---|---|---|
| Official HTTPS install (`-Version v0.7.0-rc.1`) | Windows `install.ps1` | Authenticate via `gh attestation verify` (`release.yml@refs/tags/v0.7.0-rc.1`), check SHA-256, verify self-test, install | **PASS (`exit=0`)** |
| Remote `-UnsafeLocalDevUnauthenticated` without `-LocalDir` | Windows `install.ps1` | Refuse unsafe flag for remote URLs | **PASS (`exit=1`)** |
| Local directory without signature/attestation | Windows `install.ps1` | Fail closed before extract; preserve prior valid `kernveil.exe` SHA-256 | **PASS (`exit=1`, `EXISTING_BINARY_PRESERVED_1=True`)** |
| Malformed `-AttestationBundle` JSONL | Windows `install.ps1` | Fail closed on `gh attestation verify --bundle`; preserve prior valid `kernveil.exe` | **PASS (`exit=1`, `EXISTING_BINARY_PRESERVED_2=True`)** |
| Local directory without signature/attestation | WSL2 `/bin/sh` `install.sh` | Fail closed by default; do not install binary | **PASS (`exit=1`)** |
| Remote `--insecure-local-dev-unauthenticated` without `--local-dir` | WSL2 `/bin/sh` `install.sh` | Exit `2` before network download | **PASS (`exit=2`)** |
| Plain HTTP `--base-url http://127.0.0.1/x` | WSL2 `/bin/sh` `install.sh` | Refuse non-HTTPS transport | **PASS (`exit=1`)** |
| Interrupted / failed upgrade preservation & `-Uninstall` | Windows + WSL2 | Prior binary intact on failed install; `-Uninstall` preserves `.kernveil` state | **PASS** |
