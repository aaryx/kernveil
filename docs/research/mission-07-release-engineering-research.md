# Mission 07 Release Engineering Research (`M07-002`)

**Scope:** Evidence-backed supply-chain, build-reproducibility, artifact signing, attestation, SBOM, and GitHub Actions workflow research for KERNVEIL `v0.7.0-rc.1`.
**Constraints:** Zero external runtime Go module additions to `go.mod`; repository truth anchored to `https://github.com/aaryx/kernveil`.

## 1. Go Reproducible Builds & Module Path Alignment

- **Go Module Path (`go.mod`):** Upstream Go tooling (`go install github.com/aaryx/kernveil/cmd/kernveil@<version>`, `pkg.go.dev`, GOPROXY resolution, and SPDX/CycloneDX module coordinates) requires `module` in `go.mod` to match the authoritative public repository (`github.com/aaryx/kernveil`). The Mission 00 placeholder `github.com/kernveil/kernveil` prevents clean `go install` from `github.com/aaryx/kernveil` and creates split identity in generated SBOMs and build provenance.
- **Reproducible Go Executable Flags:**
  - `CGO_ENABLED=0` disables host C toolchain variance (`glibc`/headers) across release builds.
  - `-trimpath` removes host workspace absolute paths from debug info, DWARF metadata, and runtime `runtime.Caller` strings.
  - `-ldflags="-s -w -buildid="` strips symbol/DWARF host variation and clears Go's internal build ID (`-buildid=`).
  - Deterministic `-ldflags "-X ..."` injects `Version`, `Commit`, `Channel`, and `BuildStatus` cleanly without embedding wall-clock `time.Now()` timestamps unless clamped to `SOURCE_DATE_EPOCH`.
- **Archive & Executable Determinism Distinction:**
  - Making a Go **executable binary** bit-identical requires controlled Go compiler version + `GOOS`/`GOARCH` + `CGO_ENABLED=0` + `-trimpath -ldflags="-s -w -buildid="` + deterministic `internal/buildinfo` inputs.
  - Making a **compressed archive** (`.tar.gz` / `.zip`) bit-identical across hosts and builds ALSO requires sorted file traversal, canonical POSIX `/` header paths, fixed Unix file modes (`0755` for executables, `0644` for documentation/license files), fixed `uid=0`/`gid=0` empty owner strings, mtime clamped to `SOURCE_DATE_EPOCH` (Unix epoch UTC), deterministic gzip compression level (`gzip.BestCompression` with fixed header `ModTime` and `OS`), and deterministic zip entry flags. Standard `tar`/`zip` OS CLI utilities commonly differ across GNU tar, BSD tar, Windows `tar.exe`, and `SOURCE_DATE_EPOCH` defaults; a pure-Go stdlib archive writer eliminates OS packager drift entirely.

## 2. Cryptographic Signing, Attestation & SBOM Tooling Verification (`gh api`)

All GitHub Actions and upstream release tools were queried directly against GitHub Releases / Commit Refs on `2026-12-04` and pinned to full 40-character commit SHAs:

| Tool / Action | Verified Tag | Verified 40-Char Commit SHA | Role in KERNVEIL Release Pipeline |
|---|---|---|---|
| `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | Repository checkout with explicit tag/ref |
| `actions/setup-go` | `v7.1.0` | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` | Toolchain pin (`go-version-file: go.mod` / `1.27.4`) |
| `actions/attest-build-provenance` | `v4.2.2` | `4d101475d8b20a2381f78447822ac1eab6504dd8` | SLSA v1.0 GitHub Actions Build Provenance attestation |
| `sigstore/cosign-installer` | `v4.1.4` | `881c63bd87e38389154debd8331404ce7ca8a3ab` | Keyless Sigstore Cosign OIDC signing (`sign-blob`) |
| `anchore/sbom-action` | `v0.24.4` | `dfcb83b97731532d72be422cbc51ee64adb6fd56` | Optional CI SBOM integration wrapper |
| `anchore/syft` | `v1.57.2` | `1a72047fd46c72e0a12ee77e24b23d2316753d08` | Source & release archive CycloneDX + SPDX SBOMs |
| `anchore/grype` | `v0.122.1` | `8f3ddeddc4a4ed6314248aaf0a7c510f98db8882` | SBOM vulnerability gate |
| `google/osv-scanner` | `v2.7.1` | `02f96a40691c2d155fdda799af436e111231e365` | Repository + SBOM OSV vulnerability scan |
| `golang/vuln` (`govulncheck`) | `v1.1.4` | `d1f380186385b4f64e00313f31743df8e4b89a77` | Go stdlib & dependency vulnerability check |
| `gitleaks/gitleaks-action` | `v3.0.0` | `e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e` | Secret hygiene verification on commits |
| `goreleaser/goreleaser` | `v2.20.4` | `b642cc30205254c46a1caed3d24668acfef3a3e0` | Evaluated alternative release orchestrator (see ADR-0022) |
| `goreleaser/goreleaser-action` | `v7.3.0` | `a4f02ab5355a589de60d917a659ce617ed19b3de` | Evaluated GitHub Action for GoReleaser |
| `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | Workflow artifact handoff between build and verification jobs |
| `ossf/scorecard-action` | `v2.6.0` | `23f22cd43608bae7a1f1fa2603d7314dee9538a5` | Repository OpenSSF posture reference |

## 3. Research Finding: `govulncheck v1.1.4` on Go `1.27.4` Linux Stdlib (`M07-007`)

- **Observed Behavior:**
  - `govulncheck ./...` (`-scan=symbol` default) succeeds on `windows/amd64` with Go `1.27.4` (`No vulnerabilities found`).
  - Under `GOOS=linux GOARCH=amd64`, `-scan=symbol` fails with an internal `golang.org/x/tools` SSA AST builder panic on Linux `internal/poll/splice_linux.go` (`unexpected expr: *ast.KeyValueExpr` triggered by Go `1.27` promoted struct-literal syntax) inside `golang.org/x/vuln@v1.1.4`.
  - Under `GOOS=linux GOARCH=amd64`, `govulncheck -scan=package ./...` completes cleanly (`exit 0`, `No vulnerabilities found`).
- **Resolution & Honest Scope:**
  - Retaining `-scan=package` for Linux CI while executing full `-scan=symbol` on Windows (`scripts/dev/verify.ps1`) guarantees zero silent ignores while preventing false-negative toolchain build crashes. Release documentation explicitly reports this split (`package` analysis on Linux `1.27.4` stdlib; `symbol` analysis on Windows `1.27.4`).

## 4. Signing & Trust Boundaries: Release Signing vs Runtime `internal/provenance` (`M07-019`)

- **Release Artifacts (`KERNVEIL` Distribution):** Signed cleanly in CI using GitHub OIDC -> Sigstore Fulcio ephemeral certificates (`cosign sign-blob` generating `.sigstore.json` bundles for `SHA256SUMS` and SBOMs) + GitHub `actions/attest-build-provenance` (SLSA v1.0 provenance bound to `https://github.com/aaryx/kernveil`, workflow ref, and artifact SHA-256).
- **Runtime Third-Party Package Provenance (`internal/provenance`):** KERNVEIL enforces fail-closed offline verification. In `internal/provenance`, arbitrary unrooted Sigstore bundles currently return `StatusUnsupported` unless a real pinned, offline-trusted Fulcio/Rekor/TSA cryptographic root validation chain is present. Mission 07 explicitly refuses to claim full offline X.509/CTLog/Rekor SET verification in Go without adding heavy crypto dependencies or embedding unverified roots; runtime verification continues to return `StatusUnsupported` fail-closed when Sigstore bundles lack a trusted root profile, while operator release verification uses upstream `cosign verify-blob` and `gh attestation verify`.
