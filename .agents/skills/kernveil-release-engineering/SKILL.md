---
name: kernveil-release-engineering
description: "Design and review KERNVEIL security CI, GitHub Actions hardening, static/dependency scanning, GoReleaser, reproducible builds, Sigstore/Cosign signing, SLSA provenance, SBOMs, and OpenSSF Scorecard gates."
metadata:
  version: "1.1.0"
  domains: "K J E"
---

# kernveil-release-engineering

## Purpose and Scope

Provide concrete DevSecOps, GitHub Actions hardening, security scanning, reproducible Go build, artifact signing, and release-evidence engineering guidance for KERNVEIL — without creating runnable product CI workflows or selecting tool versions before Mission 00.

## Activation Triggers

Use when:
- Designing or auditing GitHub Actions workflows, CI permissions, security scanning gates, GoReleaser configs, build reproducibility, Cosign/Sigstore signing, SLSA provenance, or SBOM/checksum generation.
- Reviewing release readiness evidence, upgrade/packaging compatibility, or vulnerability disclosure procedures.

Do not use for:
- Runtime npm/PyPI package admission inside the KERNVEIL dependency firewall (use `kernveil-supply-chain`).
- Skill lockfile verification in Pre-00.1 (use `kernveil-skill-security`).

## Engineering Guidance

### 1. GitHub Actions and CI Privilege Isolation
- **Pin every third-party Action to a full 40-character immutable commit SHA** (with a trailing human-readable version comment, e.g., `# v4.2.2`), never floating tags (`@v4`, `@main`).
- **Default-deny token permissions:** declare top-level `permissions: {}` (or `contents: read`) and grant write/OIDC permissions (`id-token: write`, `attestations: write`, `packages: write`) ONLY on the narrow isolated release job that requires them.
- **Isolate untrusted PR execution from release/signing credentials:**
  - Never check out and execute PR-controlled code, Makefiles, tests, or scripts inside a `pull_request_target` or `workflow_run` job with write permissions or secrets!
  - Never interpolate untrusted GitHub event fields (`github.event.pull_request.title`, `head.ref`, `comment.body`) directly into `run:` shell commands (script injection); pass them through `env:` variables with proper quoting.
  - Protect `.github/workflows/`, `go.mod`, `go.sum`, and `skills.lock.json` via CODEOWNERS / branch protection / required reviews.
- **Pin Go toolchain and security scanner versions** deterministically; avoid unpinned `@latest` downloads in release pipelines.

### 2. Security Scanning Gates and Exit-Code Discipline
- Plan and gate CI across distinct checks:
  - Formatting & static correctness: `gofmt -l .`, `go vet ./...`, pinned `golangci-lint`.
  - Security & vulnerability scanning: `govulncheck ./...` (reachability-aware Go vulns), `gosec ./...` (Go SAST), `osv-scanner` / `grype` (dependency vulns), `gitleaks` (secret detection), and `ossf/scorecard-action` (repository security posture).
  - Test gates: unit + `-race` + bounded fuzz regression replay + Linux/WSL2 integration matrix.
- **Distinguish findings from tool/network errors:** inspect each scanner's documented exit-code contract. A network timeout, invalid config, or scanner crash on a mandatory gate MUST fail the gate explicitly as `TOOL_ERROR` — never silently pass and never get mislabeled as "0 vulnerabilities" or conflated blindly with findings.
- **Suppression governance:** every `#nosec`, `//nolint`, or vulnerability ignore entry requires a documented technical rationale, owner, and review/expiry date.

### 3. Reproducible Go Builds
- Checksums and version pinning alone do NOT make a build reproducible! Reproducible Go builds require controlling every build input and verifying with an **independent rebuild comparison**:
  - Pin exact Go toolchain version (`GOTOOLCHAIN=local` or verified exact toolchain) and `go.mod`/`go.sum` (or vendored sources).
  - Control build flags: `CGO_ENABLED=0` (where pure-Go target is selected; if CGO is required, pin exact C compiler/sysroot/linker deterministically!), `-trimpath`, `-buildvcs=false` (or pinned deterministic VCS metadata), `-ldflags="-s -w -buildid="`.
  - Normalize environment: fixed `SOURCE_DATE_EPOCH` (commit timestamp), `TZ=UTC`, `LC_ALL=C`, fixed `GOOS`/`GOARCH`.
  - **Verification proof:** rebuild the exact tagged commit on a separate clean environment/runner and confirm identical SHA-256 binary digests byte-for-byte.

### 4. Artifact Signing, SLSA Build Provenance, and SBOMs
- **Generate checksums, SBOMs, signatures, and provenance from the exact final release artifacts** (never re-build after signing!).
- **SBOM (`syft`):** emit SPDX and/or CycloneDX SBOM bound to exact release artifact hashes; treat SBOM as inventory evidence, not security certification.
- **Signing & Provenance (`cosign` / Sigstore + SLSA v1.x / in-toto):**
  - Prefer short-lived keyless OIDC signing (`id-token: write` inside isolated release workflow) or hardware-backed release keys; publish verification bundles (certificate + signature + Rekor transparency log entry) alongside `checksums.txt`.
  - Generate SLSA Build Provenance (`in-toto` statement + SLSA v1.x predicate) binding artifact SHA-256 to exact source repository, commit SHA, workflow ref, and builder identity.
  - **Publish copy-pasteable verification commands** pinning `--certificate-identity-regexp` / exact workflow URI and `--certificate-oidc-issuer` (never verify Cosign signatures with wildcard identity!).
  - **Honest limit:** a valid signature and SLSA provenance prove build origin and non-tampering after build, NOT that the code is vulnerability-free.
- **GoReleaser:** evaluate `goreleaser/goreleaser` in Mission 00 for deterministic archives, checksums, SBOMs, and signing hooks without prematurely locking into it in Pre-00.1.

### 5. Packaging, Matrix Verification, and Disclosure
- Test actual packaged release binaries across supported Linux/WSL2 targets (including unsupported-kernel fail-closed behavior, `--version`, `--json` schema, and exit codes).
- Document semantic versioning, config migration/compatibility policy, upgrade/downgrade limits, and a clear security disclosure contact/process (`SECURITY.md` in Mission 00+).

## Security Invariants

- Any failed or unavailable mandatory security gate blocks release fail-closed.
- No PR-controlled code executes with release signing permissions or repository secrets.
- No publishing, signing, tagging, or external network release action occurs without explicit task authorization — this skill grants none.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Using `uses: actions/checkout@v4` instead of 40-char SHA | Compromised tag silently hijacks CI and release signing | Pin every action to full commit SHA with version comment |
| Running `go test` inside `pull_request_target` | Fork PR code runs with base repo secrets/write token | Keep untrusted PR checks on `pull_request` with `permissions: read-all` / `{}` |
| Claiming "reproducible build" solely because `checksums.txt` exists | Checksums only hash one build; timestamps/paths/buildid vary across rebuilds | Set `-trimpath`, `-buildid=`, `SOURCE_DATE_EPOCH`, `TZ=UTC` and run independent rebuild diff |
| Verifying Cosign blob without pinning issuer + workflow identity | Any GitHub user can sign a malicious binary via Fulcio OIDC | Pin exact OIDC issuer and repository/workflow SAN identity |
| Installing `gosec@latest` / `golangci-lint@latest` on every CI run | Supply-chain drift and sudden unreviewed breakage | Pin exact versions/digests in CI |

## Required Verification Procedures

1. Audit workflow YAML for SHA pinning, minimal `permissions`, absence of `pull_request_target` code exec, and safe `env:` quoting.
2. Independent clean-environment rebuild comparing SHA-256 digests of every release binary.
3. End-to-end verification of `checksums.txt`, Cosign signature/bundle (with pinned issuer & identity), SLSA provenance subject digest, and SBOM completeness.
4. Record scanner versions, advisory DB timestamps, and exit codes in release evidence.

## Explicit Limitations

- Does not create runnable GitHub Actions workflows, GoReleaser configs, or signed artifacts in Mission Pre-00.1.
- OpenSSF Scorecard and SLSA provenance improve supply-chain assurance; they do not replace code review or runtime security testing.

## Authoritative References

- [goreleaser/goreleaser](https://github.com/goreleaser/goreleaser)
- [ossf/scorecard-action](https://github.com/ossf/scorecard-action) / [ossf/scorecard](https://github.com/ossf/scorecard)
- [sigstore/cosign](https://github.com/sigstore/cosign) / [Sigstore](https://www.sigstore.dev/)
- [SLSA Framework](https://slsa.dev/) / [slsa-framework/slsa](https://github.com/slsa-framework/slsa)
- [anchore/syft](https://github.com/anchore/syft) / [anchore/grype](https://github.com/anchore/grype)
- [google/osv-scanner](https://github.com/google/osv-scanner) / [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
- [securego/gosec](https://github.com/securego/gosec) / [golangci/golangci-lint](https://github.com/golangci/golangci-lint)
- [NIST SSDF (SP 800-218)](https://csrc.nist.gov/projects/ssdf)

## Acceptance Criteria

- CI workflows enforce least privilege, SHA-pinned actions, strict PR isolation, and fail-closed security gates.
- Release artifacts have verified independent-rebuild hashes, SBOMs, and identity-pinned cryptographic provenance/signatures.
- All scanner versions, DB timestamps, and suppressions are auditable and evidence-backed.
