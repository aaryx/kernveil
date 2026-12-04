# KERNVEIL Release Architecture (`M07`)

## 1. End-to-End Distribution Pipeline

1. **Deterministic Compilation (`cmd/kernveil-release` + `internal/release`)**
   - Uses `go build` with `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w -buildid= -X ..."` targeting the canonical release matrix: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`.
   - Embeds `buildinfo.Version`, `Commit`, `Channel`, `BuildStatus`, `ModulePath` (`github.com/aaryx/kernveil`), and optional explicit `SourceDateEpoch` (never ambient wall-clock timestamps).
2. **Deterministic Packaging**
   - Packages each binary alongside `README.md`, `LICENSE`, `SECURITY.md`, and `THIRD_PARTY_NOTICES.md` into `.tar.gz` (POSIX) or `.zip` (Windows) using stdlib `archive/tar`, `compress/gzip`, and `archive/zip`.
   - Enforces sorted archive paths, zeroed UID/GID, canonical `/` separators, explicit Unix permissions (`0755`/`0644`), fixed `ModTime` clamped to `SOURCE_DATE_EPOCH`, and pre-close `VerifyArchiveSafety`.
3. **Strict Checksum Manifest (`SHA256SUMS`)**
   - Emits GNU `sha256sum`-compatible sorted digests (`<64-hex>  <filename>`) and verifies manifest syntax + exact digests fail-closed.
4. **CI Scanning, SBOMs, Signing & Attestations (`.github/workflows/release.yml`)**
   - Runs source & release artifact vulnerability scans (`govulncheck`, `gosec`, `osv-scanner`, `grype`) and generates CycloneDX + SPDX SBOMs (`syft`) in unprivileged build/scan jobs (`permissions: {}`).
   - Isolates `id-token: write`, `attestations: write`, and `contents: write` strictly inside the release signing/publication job (`cosign sign-blob` OIDC keyless bundles for `SHA256SUMS` & SBOMs + `actions/attest-build-provenance` SLSA v1.0 attestations).
5. **User-Local Installers (`scripts/install/`)**
   - `install.sh` (Linux/macOS) and `install.ps1` (Windows) enforce HTTPS transport, verify `SHA256SUMS` + safe entry paths prior to extraction, verify Cosign/GH attestations when enabled/available (`--require-signature`), and preserve user security state under `~/.kernveil` across upgrades and uninstalls.
