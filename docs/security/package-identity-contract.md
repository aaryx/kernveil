# Package Identity Contract

Implementation: `internal/pkgid` (tests `pkgid_test.go`, `FuzzParsePackageIdentity`).

## 1. Record

`pkgid.Identity` is the only package identity KERNVEIL authorizes:

| Field | Meaning |
| --- | --- |
| `ecosystem` | `pypi` or `npm` (lowercase). Anything else is rejected at parse time. |
| `requested_name` | Exact caller string, retained unmodified for audit. |
| `canonical_name` | Ecosystem-normalized lookup name. |
| `requested_constraint` | Raw version requirement (may be empty). |
| `constraint_kind` | `EXACT`, `RANGE`, `DIST_TAG`, `VCS`, `URL`, `UNSUPPORTED`, `NONE`. |
| `exact_version` | Set **only** when `constraint_kind == EXACT`. |
| `source_kind` | `REGISTRY`, `LOCAL_ARCHIVE`, `LOCAL_DIRECTORY`, `GIT`, `DIRECT_URL`, `WORKSPACE`, `UNSUPPORTED`. |
| `registry_id` | `pypi` or `npm` — the approved registry identity. |
| `registry_url` | Base URL of that registry, if configured. |
| `original` | Original reference string (`name@version`, URL, path). |

## 2. Ecosystem rules

**PyPI (PEP 503):** canonical name is lowercase with runs of `-`, `_`, `.` collapsed to `-`.
The requested spelling is preserved. Names are limited in length and character set; empty names,
path separators and control characters are rejected. PyPI and npm rules are never interchanged.

**npm:** names are lowercase, URL-safe, optionally `@scope/name`. Scoped names are not split or
PEP 503-normalized. Uppercase, leading `.`/`_`, path separators and over-long names are rejected.

## 3. Version handling

- `1.2.3`, `==1.2.3` (PyPI), `v1.2.3` are EXACT after validation.
- PyPI exact versions follow PEP 440 shape (epoch, release, pre/post/dev, local) as a syntax check.
- npm exact versions follow `major.minor.patch[-prerelease][+build]`.
- `^1.2.3`, `~1.2`, `>=1,<2`, `*`, `latest`, `next`, branches and commit SHAs are **classified**
  (RANGE / DIST_TAG / VCS) and denied by policy with `VERSION_CONSTRAINT_UNSUPPORTED`.
- KERNVEIL does not implement a resolver. It never silently substitutes "latest" for a constraint.

## 4. Registry binding

The identity's `registry_id` is derived from the ecosystem, not from metadata. A package cannot
change its registry through a field in registry JSON. `registry_url` is checked against the
policy's `registry_hosts`; a mismatch is `REGISTRY_DENIED`. Package-supplied download URLs are
handled separately by the artifact fetcher (host allowlist + HTTPS), never by identity parsing.

## 5. Ambiguity

A record without ecosystem or canonical name is `PACKAGE_IDENTITY_AMBIGUOUS` and cannot be
authorized. Lookup results carry their own classification (`PACKAGE_NOT_FOUND`,
`VERSION_NOT_FOUND`, `REGISTRY_UNAVAILABLE`, `METADATA_INCOMPLETE`) so a missing package is never
confused with a broken registry.

## 6. purl

`pkgid` produces `pkg:pypi/<canonical>@<exact>` and `pkg:npm/<name>@<exact>` (scoped npm names
percent-encode `/` as `%2F`) for SBOM output. purl is evidence formatting, not authorization.

## 7. Negative tests

- Malformed/empty names, path traversal, control characters, uppercase npm names.
- Python/npm normalization differences (`My_Pkg..Name` vs `My-Pkg`).
- Scoped npm names and attempts to escape the scope.
- Range/dist-tag/VCS/URL constraints classified and denied.
- Registry mismatch (`registry_url` host not in policy) denied.
- Fuzz: arbitrary ecosystem/name/constraint strings never panic and never yield EXACT without a
  validated version.
