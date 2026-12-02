# Mission 02 — Software Supply-Chain Security Research

Status: evidence collected 2026-12-01. Only sources actually consulted are cited. Numerical
findings are quoted from the cited source; no figure is inferred from unrelated data.

## 1. Package hallucination and slopsquatting

**Primary study:** Joseph Spracklen, Raveen Wijewickrama, A H M Nazmus Sakib, Anindya Maiti,
Bimal Viswanath, Murtuza Jadliwala, *"We Have a Package for You! A Comprehensive Analysis of
Package Hallucinations by Code Generating LLMs"*, USENIX Security Symposium 2025
(Distinguished Paper Award).

- Proceedings / paper: https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen
- PDF: https://www.usenix.org/system/files/usenixsecurity25-spracklen.pdf
- Artifact: https://github.com/Spracks/PackageHallucination (Zenodo record 14676377)

Verified findings (from the paper abstract and §5.1):

| Finding | Value |
| --- | --- |
| LLMs evaluated | 16 (commercial + open source) |
| Languages | Python and JavaScript |
| Code samples generated | 576,000 |
| Package references analyzed | 2.23 million |
| Hallucinated references | 440,445 (19.7%) |
| Unique non-existent package names | 205,474 |
| Hallucinated names regenerated in all 10 reruns | 43% |
| Regenerated at least once in 10 reruns | 58% |

The paper reports average rates of roughly 21.7% for open-source models and 5.2% for commercial
models. It also evaluates mitigations (RAG, self-detection, fine-tuning) and finds none eliminate
the behavior.

**What this means for KERNVEIL, and what it does not.** A nonexistent name is evidence that the
recommendation is wrong, not proof that a model produced it: a human typo produces the same signal.
Repeatability makes an attack cheap, because an adversary can register a name that models reliably
invent. It does not make an existing name safe: a package that exists, is old, or is popular can
still be malicious. Slopsquatting detection therefore belongs in a deterministic policy whose
outcome is deny-or-review, never in a "risk score" that can override a hard deny.

KERNVEIL implements existence/version/age/deny/metadata/provenance signals (Mission 02). It does
**not** implement name-similarity (edit distance/confusable) scoring; the paper itself notes many
hallucinated names are not near-misses, so similarity would add false confidence. This omission is
recorded in `docs/security/limitations.md`.

## 2. Python packaging

Sources: https://docs.pypi.org/api/json/, https://docs.pypi.org/api/index-api/,
https://packaging.python.org/en/latest/specifications/, https://pip.pypa.io/en/stable/topics/secure-installs/,
https://github.com/pypa/pip, https://github.com/pypi/warehouse.

Adopted rules:

- **PEP 503 normalization** — lowercase, runs of `-_.` become `-`; used for canonical lookup only.
  The original requested spelling is retained in the identity record for audit.
- **PEP 440 exact versions only.** KERNVEIL classifies `==1.2.3` (and a bare `1.2.3`) as EXACT.
  Ranges, wildcards, extras, environment markers, URLs and VCS references are classified
  unsupported and denied. This is a deliberate narrowing, not pip-compatible resolution.
- **JSON API** — `GET /pypi/<name>/json` gives project metadata (releases, `requires_python`);
  `GET /pypi/<name>/<version>/json` gives version-specific files with `digests.sha256` and
  `requires_dist`. KERNVEIL treats the version-specific call as best-effort: failure is recorded in
  `ArtifactsError` and can never authorize an install.
- **Hashes** — `requirements.txt --hash=sha256:...` is the only Python dependency input KERNVEIL
  accepts as a pinned set. A plain requirements file is not a resolved graph and is rejected as
  incomplete by the closure rule.
- **Install-time code execution** — sdist builds execute build backends. pip's hash-checking mode
  constrains artifacts, not build behavior. KERNVEIL's strict profile plans `pip install` with
  `--require-hashes`, `--only-binary=:all:`, `--no-deps`, `--no-build-isolation` semantics where
  supported, and does not claim this makes installed code harmless.
- **Yanked releases** are recorded; policy does not silently accept a yanked exact version.

## 3. JavaScript packaging

Sources: https://docs.npmjs.com/, https://github.com/npm/cli, https://github.com/npm/node-semver,
https://github.com/npm/pacote, https://github.com/npm/registry, https://registry.npmjs.org/.

Adopted rules:

- **Name validation** — lowercase, URL-safe, optional `@scope/`; scoped names are never normalized
  with Python rules. Uppercase or path-like names are rejected.
- **Semver** — only an exact `major.minor.patch[-prerelease][+build]` is accepted. `^`, `~`, `*`,
  `latest`, ranges and dist-tags are unsupported and denied; KERNVEIL does not pretend to implement
  node-semver resolution.
- **Lockfiles** — `package-lock.json`/`npm-shrinkwrap.json` v1, v2 and v3 are parsed. `packages`
  (v2/v3) and `dependencies` (v1) trees are both understood. Exact `version`, `resolved` URL and
  `integrity` are bound per node; missing integrity means the pinned-set property is false.
- **Integrity** — npm `integrity` is SRI, usually `sha512-<base64>`. KERNVEIL parses SRI, verifies
  the strongest supported algorithm by streaming, and rejects malformed or unsupported algorithms.
- **Lifecycle scripts** — `preinstall`/`install`/`postinstall` (and `prepare` where present) mark a
  node as script-bearing. Strict policy denies the set and the mediated command adds
  `--ignore-scripts`; this does not prevent later execution of installed package code at runtime.
- **Non-registry sources** — `file:`, `git:`, `http(s):` tarballs, aliases and workspace links are
  classified (LOCAL_ARCHIVE, LOCAL_DIRECTORY, GIT, DIRECT_URL, WORKSPACE) and denied unless policy
  explicitly allows that source class.

## 4. Vulnerability intelligence

Sources: https://osv.dev/, https://google.github.io/osv.dev/, https://github.com/google/osv.dev,
https://github.com/google/osv-scanner, https://github.com/github/advisory-database,
https://github.com/ossf/scorecard.

KERNVEIL queries the OSV API (`POST https://api.osv.dev/v1/query`) with ecosystem, canonical name
and exact version. It records advisory IDs, aliases, withdrawal status, references and only
**stated** severity (`database_specific.severity` / `severity[].score` when a textual level is
present). It does not compute CVSS vectors itself and never invents a severity. Unknown severity is
a policy decision (`allow_unknown_severity`), and "no matching advisories" is explicitly not a
statement of safety.

## 5. Provenance, signatures and artifacts

Sources: https://docs.sigstore.dev/, https://github.com/sigstore/sigstore-go,
https://github.com/in-toto/attestation, https://slsa.dev/, https://docs.pypi.org/attestations/,
https://docs.npmjs.com/generating-provenance-statements/.

Findings that shaped the design:

- PyPI and npm can expose attestations/provenance, but **exposing** an attestation is not
  verification. Verification requires a trust root, a signature check over the exact statement, and
  a subject-digest match with the artifact KERNVEIL actually hashed.
- Sigstore adds Fulcio, Rekor and a transparency-log trust model. Implementing a compatible client
  correctly is a project in itself and would add a large dependency/trust-root surface.
- Therefore Mission 02 implements an explicit fail-closed `Provider` interface:
  `UnsupportedProvider` (honest default) and a narrow `KeyedAttestationProvider` that verifies a
  DSSE-style envelope signed by an explicitly configured Ed25519 key, with in-toto statement type,
  optional predicate-type/builder restrictions, and mandatory subject digest binding.
- This profile is **not** Sigstore/SLSA conformance and does not use a transparency log. A policy
  requiring provenance denies unless the keyed provider verified the statement.

## 6. SBOM

Sources: https://cyclonedx.org/, https://github.com/CycloneDX/specification, https://spdx.dev/.

CycloneDX 1.5 JSON was selected for the first exporter: compact, widely consumed, and expressive
enough for purl + hashes + dependency relationships. KERNVEIL labels its output
`kernveil:inventory_scope=RESOLVED_NOT_INSTALLED`; it is generated only from a verified installation
plan and never claims to describe installed state. SPDX is not implemented.

## 7. Competitive context (documented capabilities only)

- **Socket.dev** — behavioral analysis of package code and install scripts at PR time.
- **Endor Labs / Snyk** — SCA plus reachability and policy; broad platform scope.
- **Google osv-scanner** — lockfile/SBOM scanning against OSV; no installer mediation.
- **OpenSSF Scorecard** — project-health signals, not artifact authorization.
- **OpenSSF package-analysis / malicious-packages** — dynamic sandboxing and curated malicious
  package data.

KERNVEIL's distinction is a local, deterministic, deny-by-default policy that binds an exact
artifact and an immutable plan to a mediated installer invocation, with durable authorization
evidence. It is not an SCA platform, does not run packages in a sandbox, and does not claim
behavioral malware detection.
