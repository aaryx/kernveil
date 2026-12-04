# Release Verification Security Contract

**Applies To:** `v0.7.0-rc.1` and subsequent official KERNVEIL releases from `https://github.com/aaryx/kernveil`.

## Guarantees

1. **Zero Silent Unverified Execution in Official Installers:**
   - `scripts/install/install.sh` and `scripts/install/install.ps1` **always** download `SHA256SUMS` over HTTPS (unless operating intentionally via `--local-dir` / `-LocalDir`) and verify exact lowercase 64-character hex SHA-256 of the downloaded archive **before** extracting any file.
   - Installers inspect archive entry paths prior to extraction to reject `..` traversal, root `/`/`\` prefixes, drive letters, and symlinks (`VerifyArchiveSafety`).
   - Passing `--require-signature` / `-RequireSignature` fails closed if neither Cosign (`SHA256SUMS.sigstore.json`) nor GitHub SLSA Build Provenance (`gh attestation verify`) succeeds.
2. **State Preservation Across Upgrade / Uninstall:**
   - Upgrading or uninstalling replaces or removes only the executable in the user binary directory (`~/.local/bin/kernveil` or `%LOCALAPPDATA%\kernveil\bin\kernveil.exe`) using temp-file staging + `version --json` self-check + replacement.
   - User security state (`~/.kernveil`, audit journals, keyring stores, pending/claimed approvals, tool trust store, workspace snapshots, `kernveil.json`) is **never deleted or reset**.
3. **Channel & Stability Transparency:**
   - Pre-releases embed `channel: "rc"`, `build_status: "pre-release"`, and `prerelease: true` on GitHub Releases. Local development compiles embed `channel: "dev"`, `build_status: "unreleased-dev"`.

## Explicit Limitations

- Official Cosign & GitHub SLSA attestations apply only to artifacts downloaded from official `https://github.com/aaryx/kernveil/releases` CI workflows; local `go build` or `go install` binaries reflect local toolchain provenance.
- Installer scripts do not install third-party tools automatically when `cosign` or `gh` are absent; cryptographic signature verification requires `--require-signature` plus `cosign` or `gh` CLI availability on the operator host.
- Package managers (`brew`, `winget`, `scoop`, `apt`, `rpm`) and OCI container images are explicitly deferred beyond `v0.7.0-rc.1`.
