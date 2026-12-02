# Dependency Graph Evidence

Package: `internal/depgraph`. Command: `go test -count=1 ./internal/depgraph` → **PASS**, 83.7%
package-local coverage.

## Tests executed

| Test | Property established |
| --- | --- |
| `TestParseNPMLockV3` | `packages` map → exact nodes, edges, integrity digests, depth |
| `TestParseNPMLockRejectsMalformedAndUnsupported` | malformed JSON, unknown lockfile versions, non-registry URLs rejected |
| `TestMissingRuntimeDependencyMakesGraphIncomplete` | closure false + bounded `Missing` + stable reason |
| `TestLockV1Parsing` | nested `dependencies` v1 tree, multiple versions of one package |
| `TestParsePythonRequirementsHashes` | `--hash=sha256:` pins → PinnedSet; closure explicitly not established |
| `TestPythonRequirementsRejectRangesAndMissingHashes` | ranges/unpinned lines rejected |
| `TestValidateRejectsConflictingIdentity` | same `name@version` with different digests → `ErrIdentityConflict` |

Fuzz: `FuzzParseNPMLockfile` 128,369 executions; `FuzzParsePythonRequirements` 235,959 executions;
0 crashes.

## Bounds observed

- 5,000 nodes / 50,000 edges / depth 64 / 8 MiB input defaults enforced; errors are
  `ErrGraphTooLarge` / `ErrDepthExceeded` rather than truncation.
- Cycles counted (`Cycles`) without infinite traversal.
- Benchmark: 200-dependency v3 lockfile parses in **1.055 ms**, 42.7 MB/s, 606 KB, 7,093 allocs.

## Limitations

- Only npm lock v1/v2/v3 and hash-pinned requirements are supported; yarn/pnpm/poetry/uv are not.
- A requirements file is never treated as a complete closure.
- Environmental markers/optional platform conditions are recorded as node flags, not resolved into
  per-platform graphs.
