# Mission 07 Reproducibility Verification Report (`M07-012`, `M07-013`)

**Version Rehearsed:** `v0.7.0-rc.1`
**Source Commit:** `b18cd7adb8c54461e59c7c8a912da4fe99198abc`
**Toolchain:** Go `1.27.4` (`windows/amd64` host), `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w -buildid= ..."`
**Packager:** Pure-Go stdlib deterministic archive writer (`internal/release` / `cmd/kernveil-release`) with `SOURCE_DATE_EPOCH=1764786055` (`2026-12-03T18:20:55Z`).

## 1. Dual Clean Build Comparison (`b1` vs `b2`)

Two independent clean release builds (`b1` and `b2`) were executed sequentially into separate output directories (`-out .artifacts/rehearsal/b1` and `-out .artifacts/rehearsal/b2`) on a static working tree:

| Target (`GOOS/GOARCH`) | Executable Match (`b1 == b2`) | Binary Size (Bytes) | Archive Filename | Archive Match (`b1 == b2`) | Archive Size (Bytes) | Verified SHA-256 Digest |
|---|---|---|---|---|---|---|
| `linux/amd64` | **IDENTICAL** | `9,298,044` | `kernveil_v0.7.0-rc.1_linux_amd64.tar.gz` | **IDENTICAL** | `3,860,596` | `3e715a42d23191198f39abe70d9e0cab2ea56a25dcd887393bd17cf3023d7864` |
| `linux/arm64` | **IDENTICAL** | `8,323,196` | `kernveil_v0.7.0-rc.1_linux_arm64.tar.gz` | **IDENTICAL** | `3,439,948` | `c7319a876954c0c128912c2024fb9a3839820b353a8b5d945c75804dac963001` |
| `darwin/amd64` | **IDENTICAL** | `9,312,080` | `kernveil_v0.7.0-rc.1_darwin_amd64.tar.gz` | **IDENTICAL** | `3,855,909` | `cb8095e8dd431d497059b33e356eb247b6608a760d7458aa58f9a03fa0d6f514` |
| `darwin/arm64` | **IDENTICAL** | `8,542,370` | `kernveil_v0.7.0-rc.1_darwin_arm64.tar.gz` | **IDENTICAL** | `3,557,790` | `171f9077b33f489e07fd3750abba938098794628ae051267d9d1c6f32b216c94` |
| `windows/amd64` | **IDENTICAL** | `9,399,808` | `kernveil_v0.7.0-rc.1_windows_amd64.zip` | **IDENTICAL** | `4,052,575` | `cf69662894d0fe3caa3f0caf473d948ec8282a933991570c0d28846674951187` |

- `SHA256SUMS_IDENTICAL=True` across both full runs.
- Note: An initial rehearsal overlapped concurrent edits to `README.md`/`SECURITY.md` mid-run (catching `bin_eq=True` while doc text changed between `b1` and `b2`); re-running on an unmodified workspace confirmed `bin_eq=True`, `arc_eq=True`, and `SHA256SUMS_IDENTICAL=True` across all 5 targets.

## 2. CI Bit-for-Bit Enforcement

`.github/workflows/release.yml` embeds this identical dual-build comparison (`diff -u .artifacts/build-1/SHA256SUMS .artifacts/build-2/SHA256SUMS`) before uploading or signing any artifact on `ubuntu-latest`.

## 3. Honest Scope Boundary

- Reproducibility of **signed/attested assets** (`SHA256SUMS.sigstore.json`, GitHub SLSA attestation bundles) does not apply because keyless OIDC signatures bind unique Rekor log indices and Fulcio ephemeral certificates per signing event; only binaries, archives, and `SHA256SUMS` are bit-for-bit reproducible.
