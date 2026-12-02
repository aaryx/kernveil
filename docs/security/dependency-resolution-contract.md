# Dependency Resolution Contract

Implementation: `internal/depgraph`, `internal/registry`, `internal/installplan`, `internal/installer`.

## 1. What KERNVEIL resolves

KERNVEIL does **not** implement npm or pip resolution. It accepts an already-resolved, exact,
integrity-bearing dependency set from a supported lockfile, or a single exact package identity for
metadata verification. Resolution is therefore "import and verify", not "solve".

Supported inputs:

| Input | Format | Completeness semantics |
| --- | --- | --- |
| `package-lock.json` v3 | `packages` map | `ClosureEstablished` only if the root's declared dependencies all resolve to parsed nodes and every non-root node has an exact version + integrity |
| `package-lock.json` v2 | `packages` (+ legacy `dependencies`) | same as v3 |
| `package-lock.json` v1 / `npm-shrinkwrap.json` | `dependencies` tree | same, using nesting for multiple versions |
| `requirements.txt --hash=...` | PEP 508 lines with `--hash` | `PinnedSet` only if every requirement is exact and hash-pinned; closure is **not** established without a full transitive set |

Unsupported and denied: plain `requirements.txt` without hashes, `pyproject.toml` ranges, poetry/
pdm/uv lockfiles, yarn/pnpm lockfiles, `package.json` ranges, and any file whose format cannot be
verified. A requirements file is never presented as a complete closure.

## 2. Graph model

`depgraph.Graph` carries `Ecosystem`, `Format`, `Roots`, `Nodes`, `Edges`, `Cycles`, `MaxDepth` and
`Completeness`. Each node has ecosystem, name, exact version, lockfile path, resolved URL, integrity
string and parsed digests, size, source class, dev/optional flags, install-script flag and shortest
depth. Node identity is `ecosystem/name@version`; duplicate identities must agree on digest, else
`ErrIdentityConflict`.

Bounds: 5,000 nodes, 50,000 edges, depth 64, 8 MiB input, 32 missing entries by default. Exceeding
a bound fails parsing (`ErrGraphTooLarge`, `ErrDepthExceeded`) rather than truncating silently.

Cycles are counted and reported; they do not make the graph invalid, but depth/size limits still
apply. Multiple versions of one package are distinct nodes and each must be verified.

## 3. Completeness rules

- `ClosureEstablished` means every dependency edge required by the root is present in the parsed
  file. Missing entries are listed (bounded) and produce a stable `Reason`
  (`DEPENDENCY_GRAPH_INCOMPLETE` family).
- `PinnedSet` means every node has an exact version and an integrity digest.
- Policy `require_complete_closure` denies when closure is not established. Installation planning
  requires it; single-package checks use `Candidate.PackageOnly` to skip graph closure explicitly
  and never claim a graph was verified.

## 4. Source restrictions

Node sources are classified as `REGISTRY`, `LOCAL_ARCHIVE`, `LOCAL_DIRECTORY`, `GIT`, `DIRECT_URL`,
`WORKSPACE`, `UNSUPPORTED`. Strict policy allows only `REGISTRY`. Every distinct source in the graph
is evaluated; one denied source denies the graph (`DEPENDENCY_SOURCE_DENIED`). npm aliases and
workspace links are not rewritten into registry identities.

## 5. Install scripts

Any node with `HasInstallScript` sets the graph's script signal; policy denies unless
`allow_install_scripts` is true (`INSTALL_SCRIPT_PROHIBITED`). The mediated npm command additionally
passes `--ignore-scripts`; this is defense in depth, not a claim that installed code never runs.

## 6. Graph digest

`Graph.Digest()` canonicalizes nodes (sorted) and edges and returns SHA-256 over a fixed structure.
The digest is included in installation plans and SBOM evidence; it is not an authorization token by
itself.

## 7. Evidence and tests

`docs/verification/dependency-graph-evidence.md` lists fixtures: v1/v2/v3 lockfiles, cycles,
duplicate identity conflicts, missing integrity, unsupported sources, oversized graphs, depth
limits, malformed JSON, hash-pinned and unpinned requirements, and fuzz results for both parsers.
