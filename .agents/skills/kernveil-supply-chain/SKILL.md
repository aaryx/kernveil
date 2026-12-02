---
name: kernveil-supply-chain
description: "Design and review KERNVEIL dependency firewall and supply-chain security: npm/PyPI identity normalization, dependency confusion, package age vs trust, slopsquatting, exact artifact digest verification, lockfiles, Sigstore/SLSA v1.x provenance, SBOM, and OSV."
metadata:
  version: "1.1.0"
  domains: "E F C"
---

# kernveil-supply-chain

## Purpose and Scope

Provide concrete engineering guidance for deterministic package admission, registry metadata verification, exact artifact digest validation, cryptographic provenance verification, and vulnerability/SBOM handling for npm and PyPI (and Go supply-chain tooling) without runtime ML/LLM dependencies or automatic package installation.

## Activation Triggers

Use when:
- Designing or reviewing package admission policies, npm/PyPI registry clients, dependency-confusion routing, package-age gates, slopsquatting/typosquatting rules, lockfile validation, or artifact digest checks.
- Implementing Sigstore/Cosign/in-toto/SLSA provenance verification, OSV vulnerability queries, or SBOM ingestion/generation.

Do not use alone for:
- Go HTTP transport/DNS-rebinding mechanics (pair with `kernveil-go-security`).
- KERNVEIL's own release CI/signing pipeline (pair with `kernveil-release-engineering`).

## Engineering Guidance

### 1. Ecosystem-Specific Identity and Normalization (Keep npm and PyPI Strictly Separate)
- **PyPI (PEP 503, PEP 440, PEP 508, PEP 691):**
  - Normalize distribution names per PEP 503: lowercase and collapse any run of `[-_.]+` to a single `-` (`My_Pkg.Name` == `my-pkg-name`).
  - Canonicalize versions strictly per PEP 440 (epochs, pre/post/dev releases, local versions `+...`); reject unparseable versions fail-closed.
  - Prefer PEP 691 Simple Repository API (`application/vnd.pypi.simple.v1+json`) or verified PyPI JSON API (`/pypi/<name>/<version>/json`) with explicit schema parsing; honor `yanked` markers explicitly per policy.
  - Distinguish wheel (`.whl`, platform/ABI/Python tags) vs sdist (`.tar.gz`, requires arbitrary build execution to install!).
- **npm:**
  - Parse scoped (`@scope/name`) vs unscoped (`name`) identifiers strictly per npm naming rules; URL-encode `/` in scoped package metadata requests (`@scope%2Fname`) without introducing path traversal.
  - Verify exact version (no floating semver ranges `^`/`~`/`*`/`latest` at execution admission without pinned resolution), check `deprecated` and `time` metadata (`time[version]`, `unpublished`), verify `dist.tarball` origin matches the authorized registry host (prevent tarball URL redirection to attacker host!), and verify `dist.integrity` (Subresource Integrity `sha512-...`).

### 2. Dependency Confusion and Registry Routing (Fail-Closed)
- **Private namespace reservation:** map internal scopes (`@corp/*`), prefixes, or explicit internal package lists to the designated private registry ONLY.
- **Zero fallback to public registries:** if a private registry returns `404`, `5xx`, timeout, TLS error, or network failure for a reserved private package, **DENY immediately** — never fall through to `registry.npmjs.org` or `pypi.org`.
- **Unavailability policy (registry offline / 429 / 5xx / malformed JSON):** when mandatory registry verification cannot complete (and no valid, unexpired, policy-permitted pinned cache entry exists), **fail closed (`DENY`)**. Explicitly document cache TTL, stale-while-error prohibition for mandatory checks, and offline air-gapped lockfile mode as separate explicit policy modes.

### 3. Package Age Policies, Slopsquatting, and Advisory Signals vs Trust
- **Package age is NOT package trust!** A minimum package age gate (e.g., deny packages/versions published < N days ago) is a deterministic friction control against freshly registered slopsquatting/typosquatting/zero-day malware drops — it does **NOT** prove an older package is benign (mature packages suffer maintainer account takeovers, domain expiries, and compromised releases!).
- **Strict monotonicity:** advisory signals (package age, download counts, maintainer count, OpenSSF Scorecard score, edit-distance heuristics) may ONLY tighten controls (trigger `DENY` or require explicit human approval) — **they MUST NEVER override or bypass a hard `DENY` policy rule** (such as blocklisted package, hash mismatch, private-namespace violation, or failed provenance).
- **Slopsquatting & nonexistent packages:** deny nonexistent (`404`) packages outright; never "auto-correct" or silently substitute a similarly named package. Document deterministic typosquatting/homoglyph rules and their false-positive boundaries explicitly.

### 4. Exact Artifact Resolution, Digest Verification, and Safe Inspection
- **Bind `(registry_origin, canonical_package_name, exact_version, artifact_filename, cryptographic_digest)` atomically.**
- **Verify downloaded bytes against the trusted digest (`SHA-256` / `SRI sha512`) BEFORE extraction or installation** — stream-hash the exact bytes written to staging and use that exact verified artifact (never check metadata digest on URL A and let `npm`/`pip` re-download unverified bytes from URL B!). Remember: a digest fetched from the same compromised registry proves transport/mirror consistency relative to that registry, NOT upstream source integrity — lockfile pinning and cryptographic provenance provide stronger anchors.
- **No code execution during inspection:** never run `npm` lifecycle scripts (`preinstall`/`install`/`postinstall` — require `--ignore-scripts`), Python `setup.py` / PEP 517 build backends, or module imports to extract metadata.
- **Transitive dependencies & lockfiles:** validate the **entire resolved transitive closure** (including platform-specific and optional dependencies) from pinned lockfiles (`package-lock.json`, `requirements.txt --require-hashes`, `uv.lock`/`poetry.lock`), rejecting unpinned VCS URLs, raw HTTP URLs, or missing digests. Bound archive extraction (zip/tar slip, symlinks, decompression bombs).

### 5. Provenance, Sigstore, SLSA v1.x, SBOM, and OSV
- **Provenance verification (in-toto + SLSA v1.x + Sigstore):**
  - Verify the cryptographic signature and transparency log inclusion (Rekor inclusion proof / signed timestamp against a pinned TUF trusted root — never accept an unverified bundle!).
  - Verify the in-toto Statement `subject[].digest` matches the **exact bytes of the downloaded artifact** byte-for-byte.
  - Verify the SLSA v1.x predicate (`buildDefinition` / `runDetails.builder.id`) AND Fulcio OIDC certificate claims: expected **issuer**, **source repository URI**, **workflow path/ref**, and **builder identity** — a valid Sigstore signature from an attacker's repo/fork proves nothing unless identity claims are pinned!
  - Note SLSA version precision: SLSA v1.x uses Build Track levels (Build L0–L3), not legacy unqualified "Levels 1–4".
  - **Honest limit:** provenance proves *where and how an artifact was built*, NOT that the source code is benign or vulnerability-free.
- **OSV & Vulnerability Scanners (`osv-scanner`, `govulncheck`, `grype`):**
  - Record database/advisory freshness timestamp, exact affected version range, and symbol reachability (where available, e.g., `govulncheck`) separately.
  - **Distinguish findings from tool/network errors** using each scanner's documented exit-code contract — a scanner crash, network timeout, or DB parse failure must NEVER be silently treated as "0 vulnerabilities" or conflated with a clean pass.
- **SBOM (`syft` SPDX/CycloneDX) & Scorecard:** inventory and posture metadata only; neither authorizes execution or replaces digest/provenance verification.

## Security Invariants

- No runtime ML/LLM inference for package scoring or slopsquatting detection.
- Hard policy `DENY` is monotonic and cannot be bypassed by high popularity, old package age, or high Scorecard/low risk score.
- Private namespaces never fall back to public registries; unavailable mandatory registries fail closed.
- Zero execution of untrusted package install/build scripts during vetting.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Treating package age > 30 days as "trusted/allow" | Compromised mature packages bypass policy | Use age only as an optional stricter gate; never as proof of trust |
| Checking `npm` metadata hash, then running `npm install pkg@1.2.3` | TOCTOU / different tarball / lifecycle script RCE | Pin lockfile + verify exact tarball digest + enforce `--ignore-scripts` |
| Verifying Sigstore signature without checking SAN/repo/workflow | Attacker signs malware from their own GitHub Actions repo | Pin expected OIDC issuer, source repo URI, workflow ref, and builder ID |
| Falling back to public PyPI/npm when private registry returns 404/503 | Classic dependency confusion attack installs public Trojan | Bind private prefixes strictly; fail closed on any private-registry error |
| Accepting `dist.tarball` pointing to arbitrary external host | Compromised metadata redirects download to attacker server | Enforce registry host/origin allowlist on tarball/wheel URLs |
| Treating nonzero scanner exit uniformly as either "findings" or "ignore" | Masks scanner crash/offline failure or confuses findings with tool errors | Parse each tool's documented exit codes and fail closed on mandatory check errors |

## Required Verification Procedures

1. Deterministic fixture suite covering: PyPI PEP 503 normalization collisions (`foo_bar` vs `foo-bar`), npm scoped encoding, dependency confusion (`404`/`503` on private registry -> `DENY`), nonexistent package (`404` -> `DENY`), registry offline/timeout/429/malformed JSON -> `DENY`, tarball host mismatch, exact digest mismatch, forged Sigstore bundle (valid sig from wrong repo/subject digest mismatch), yanked/unpublished versions, transitive unpinned dependency, archive zip-slip/bomb.
2. Property/negative test proving hard-deny monotonicity regardless of package age or advisory risk score.

## Explicit Limitations

- Exact registry response schemas, offline cache design, and Sigstore Go verifier library (`sigstore-go`) selection belong to Mission 00.
- Cryptographic digests and provenance cannot detect a malicious commit merged by a legitimately authorized upstream maintainer.

## Authoritative References

- [PyPI API Documentation](https://docs.pypi.org/api/)
- [npm Documentation & Provenance](https://docs.npmjs.com/)
- [SLSA Framework](https://slsa.dev/) / [slsa-framework/slsa](https://github.com/slsa-framework/slsa)
- [Sigstore](https://www.sigstore.dev/) / [sigstore/cosign](https://github.com/sigstore/cosign)
- [in-toto/in-toto](https://github.com/in-toto/in-toto)
- [OSV](https://osv.dev/) / [google/osv-scanner](https://github.com/google/osv-scanner)
- [ossf/scorecard](https://github.com/ossf/scorecard)
- [anchore/syft](https://github.com/anchore/syft) / [anchore/grype](https://github.com/anchore/grype)

## Acceptance Criteria

- Package admission deterministically binds registry, normalized identity, exact version, and verified artifact digest across direct and transitive dependencies.
- All offline/error/confusion/forged-provenance fixtures fail closed without executing package scripts.
- Advisory signals (age, Scorecard, heuristics) are proven unable to override hard policy denials.
