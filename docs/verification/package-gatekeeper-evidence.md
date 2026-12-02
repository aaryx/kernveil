# KERNVEIL — Package Gatekeeper Evidence (Mission 00.1)

**Verification Date:** 2026-11-29  
**Components:** `internal/registry` (`58.2%` statement coverage under `-race`), `internal/supplychain` (`88.5%` statement coverage under `-race`)  
**Fuzzing:** `FuzzNormalizePackageName` ran `340,395` executions over `16.197s` (`168` corpus entries, zero panics/failures).  
**Benchmark:** `BenchmarkSupplyChainEval-12`: ~`110,731–116,520 ns/op`, ~`9.4 KB/op`, `107 allocs/op` (mock registry).

## Bugs Discovered and Fixed During Mission 00.1

1. **PyPI Consecutive Dots Normalization (`DEF-010`):**
   - [`internal/registry/registry.go`](file:///d:/Project/KERNVEIL/internal/registry/registry.go) (`NormalizePackageName`) previously rejected valid PyPI PEP 503 names containing `..` (e.g. `My_Pkg..Name`) while accepting dots/underscores. Fixed so PyPI collapses `[-_.]+` runs to `-` (while still rejecting `/`, `\`, `.`, `..`, NUL, control chars, and whitespace), keeping strict `..` rejection for npm.
2. **Scoped npm URL Path Double-Encoding (`DEF-011`):**
   - `httpFetcher.getJSON` previously assigned escaped strings (e.g. `/@corp%2Fui`) to `url.URL.Path`, causing Go's `net/url` to double-escape `%2F` into `%252F`. Fixed by assigning unescaped path to `target.Path` and preserving encoded form in `target.RawPath`.

## Verified Invariants

- **HTTPS Enforcement & Redirect Blocking:** Verified offline in `internal/registry/registry_test.go` (`http://` rejected unless `AllowInsecureHTTP` explicitly set by tests; HTTP redirects return `ErrRedirectBlocked`).
- **Response Size Bounds & Non-200 Handling:** Verified `MaxResponseBytes` truncation -> `ErrInvalidResponse`, HTTP 429 -> `ErrRegistryUnavailable`, missing timestamps -> `ErrInvalidResponse`, missing requested version -> `ErrVersionNotFound`.
- **Fail-Closed Supply Chain Evaluation:** Explicit denylist overrides allowlist; age check (`min_package_age_days`, default 90) rejects recently published releases; `MUT-04` (treating registry failure / 404 as allowed) was **CAUGHT** by `TestChecker_MockRegistriesAndAgePolicy`.
- **Live Read-Only Registry Smoke Runs (Zero Package Installs):**
  - `kernveil.exe package check --registry pypi --name requests --json` -> exit `0`, `POLICY_CHECKS_SATISFIED` (`2.34.2`, published `2026-05-14T19:25:26.443Z`, age `198` days).
  - `kernveil.exe package check --registry npm --name express --json` -> exit `3` (`ExitPolicyDenied`), `PACKAGE_TOO_RECENT` (`5.3.0`, published `2026-10-09T12:56:54.505Z`, age `51` days < `90` days).
  - `kernveil.exe package check --registry pypi --name nonexistent-kernveil-typosquat-999 --json` -> exit `3`, `PACKAGE_NOT_FOUND`.

## Explicit Trust Limitations (Mission 00/00.1 Scope)

As stated verbatim in `CheckResult.TrustDisclaimer`, `package check` inspects registry JSON metadata only:
- It does **not** intercept `pip`/`npm`/`uv`/`pnpm` installer invocations.
- It does **not** verify tarball/wheel SHA-256 digests against lockfiles, Sigstore/Cosign signatures, SLSA provenance, or package contents.
- Package age thresholds reduce exposure to brand-new slopsquats but **never** prove package trustworthiness (compromised mature packages pass age checks).
