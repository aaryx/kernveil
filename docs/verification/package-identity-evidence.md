# Package Identity Evidence

Package: `internal/pkgid`. Command: `go test -count=1 ./internal/pkgid` → **PASS**, 88.4%
statement coverage (package-local, measured 2026-12-01).

## Tests executed

| Test | Property established |
| --- | --- |
| `TestParsePyPIPackageIdentity` | PEP 503 normalization (`My_Pkg..Name` → `my-pkg-name`); requested spelling retained |
| `TestParseNPMPackageIdentity` | scoped names (`@scope/pkg`) accepted; uppercase/path forms rejected |
| `TestRegistryIdentityIsExplicit` | ecosystem determines registry id; registry URL retained |
| `TestIdentityPURLAndBound` | purl rendering, scoped-name escaping |
| `TestNormalizeExactVersionStrictness` | `1.2.3`/`==1.2.3` EXACT; ranges/dist-tags/VCS classified, not coerced |
| `TestParseNeverAppliesCrossEcosystemRules` | PyPI dot/underscore collapsing is not applied to npm, and vice versa |
| `TestParseRejectsOversizedAndControlCharacters` | length/character bounds; control chars and separators rejected |

Fuzz target `FuzzParsePackageIdentity` ran 8 s, **350,165 executions**, 0 crashes, 0 failures.

## Observed classifications

- `pip install "requests>=2"` → `RANGE`, denied as `VERSION_CONSTRAINT_UNSUPPORTED`.
- `npm i left-pad@latest` → `DIST_TAG`, denied; no silent latest substitution.
- `git+https://…` → `VCS`, `DIRECT_URL`/`GIT` source classifications; denied by strict source policy.
- `My_Pkg..Name` (PyPI) → `my-pkg-name`; same string as npm is rejected.

## Limitations

- PEP 440 accepted forms are syntax-checked, not full normalized ordering; KERNVEIL never compares
  versions.
- No npm dist-tag resolution and no PEP 440 range solving by design.
- Unicode confusables are not folded.
