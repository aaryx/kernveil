# ADR-0022: Pure-Go Deterministic Release Build & Verification Pipeline

**Status:** Accepted (`Mission 07`, `M07-009`)
**Date:** `2026-12-04`

## Context

Mission 07 requires a deterministic, auditable release pipeline producing:
- Cross-compiled stripped binaries for documented supported targets (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`),
- Deterministic `.tar.gz` (POSIX) and `.zip` (Windows) release archives containing identical binaries, `README.md`, `LICENSE`, `SECURITY.md`, and `THIRD_PARTY_NOTICES.md`,
- Strict `SHA256SUMS` checksum manifests and fail-closed verification,
- CycloneDX / SPDX SBOMs, Sigstore Cosign OIDC signatures, and GitHub SLSA Build Provenance attestations in CI.

Two architectural options were evaluated:
1. **Option A — GoReleaser (`goreleaser/goreleaser@v2.20.4`)** configured via `.goreleaser.yaml`.
   - *Pros:* Popular single YAML file; handles release uploads and Homebrew formulas automatically.
   - *Cons:* Not installed in the Windows developer environment; introduces an opaque external Go orchestrator outside `go test`; platform archive behavior and host `SOURCE_DATE_EPOCH` nuances require custom hook logic to guarantee byte-for-byte reproducibility across Windows and Linux hosts; mixes privileged GitHub Release upload logic with build compilation unless carefully split.
2. **Option B — Pure-Go Stdlib Release Builder (`internal/release` + `scripts/release/build.ps1`) + Minimal CI Security Tooling (`syft`, `grype`, `osv-scanner`, `cosign`, `actions/attest-build-provenance`).**
   - *Pros:* Zero external Go dependencies (`0` additions to `go.mod`); archive generation (`archive/tar`, `compress/gzip`, `archive/zip`), `SHA256SUMS` generation/verification, and version parsing are directly unit-tested, `-race` tested, and fuzz-tested (`FuzzParseChecksums`); produces **byte-for-byte identical `.tar.gz` and `.zip` archives on both Windows and Linux hosts** by writing fixed UTC `ModTime = SOURCE_DATE_EPOCH`, zeroed UID/GID, canonical `/` separators, and explicit Unix file permissions (`0755` binary / `0644` docs) via Go stdlib rather than host OS `tar.exe`/`zip`; cleanly separates unprivileged artifact building from privileged signing/release upload jobs in `.github/workflows/release.yml`.
   - *Cons:* Requires maintaining ~350 lines of stdlib Go release code in `internal/release` and explicit upload steps in `.github/workflows/release.yml`.

## Decision

Adopt **Option B: Audited Pure-Go Deterministic Release Builder (`internal/release` + `cmd/kernveil-release`) + Dedicated Least-Privilege GitHub Actions Workflow (`.github/workflows/release.yml`)**.

## Release Build Invariants Enforced

1. **Compiler & Linker Determinism:** `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w -buildid= -X github.com/aaryx/kernveil/internal/buildinfo.Version=... -X ...Commit=... -X ...Channel=... -X ...BuildStatus=... -X ...SourceDateEpoch=..."`.
2. **Archive Determinism:** Lexicographically sorted entries; `SOURCE_DATE_EPOCH` UTC timestamp (defaulting strictly from explicit release metadata, never `time.Now()`); Unix `uid=0`/`gid=0`; empty `Uname`/`Gname`; fixed `0755` (executables) and `0644` (text files); `gzip` writer configured with `BestCompression` + fixed header `ModTime` and `OS = 255` (unknown).
3. **Fail-Closed Checksum Verification:** `VerifyChecksums` rejects malformed hex digests, path traversal (`..`, `/`, `\`), duplicate filenames, missing archives, unexpected files, or SHA-256 mismatch.
4. **Strict Privilege Separation in CI:** Build job has `permissions: {}`; SBOM/Vuln scan runs on built artifacts; signing/attestation/release upload runs only after verification passes.
