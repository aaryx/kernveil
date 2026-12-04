# Mission 08 Handoff — Remaining Hardening & GA Readiness (`v0.7.0` / `v0.8.0`)

**Incoming Baseline from Mission 07 (`v0.7.0-rc.1`):**
- Canonical Go module path aligned to `github.com/aaryx/kernveil` (`0` external Go runtime modules).
- Pure-Go deterministic cross-platform release packaging (`internal/release`, `cmd/kernveil-release`), `internal/buildinfo`, strict `SHA256SUMS` verification, `install.sh` / `install.ps1`, and least-privilege `.github/workflows/release.yml` (CycloneDX/SPDX SBOMs, keyless Sigstore Cosign, GitHub SLSA Build Provenance).

## Recommended Mission 08 Focus Areas

1. **Embedded Fulcio / Rekor Offline Root Profile in `internal/provenance` (`M07-019` follow-up):**
   - Implement offline X.509 certificate chain verification, Fulcio SCT validation, and Rekor checkpoint SET verification using pinned TUF root metadata while maintaining `0` uncontrolled runtime bloat.
2. **Streamable HTTP MCP Transport Implementation (`ADR-0020` follow-up):**
   - Implement policy-gated Streamable HTTP mediation alongside existing stdio proxy with SSRF/`netguard` session origin validation.
3. **Extended Native Platform Coverage & GA Promotion:**
   - Validate bare-metal non-WSL Linux distros (Ubuntu/Debian/Fedora), native `linux/arm64` / `darwin/arm64` runner CI checks, and evaluate Homebrew/Winget/OCI distribution only after independent security review.
4. **Targeted Coverage Push & Incremental `os.Root` Adoption:**
   - Continue raising core enforcement coverage (`sandbox`, `runtimeexec`, `cli`) and migrate remaining `G304` controlled file opens to `os.Root`.
