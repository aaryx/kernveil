# Mission 03 Handoff

From Mission 02 (partially complete, Windows AMD64). Read before attempting OS-level enforcement.

## 1. What exists and is trustworthy as a base

| Capability | State | Where |
| --- | --- | --- |
| Ecosystem identity + exact pins | Stable, fuzzed | `internal/pkgid` |
| Bounded registry clients | Stable, failure-classified | `internal/registry` |
| Lockfile graph + completeness | Stable for npm v1–v3 and hash-pinned requirements | `internal/depgraph` |
| Artifact digest/SRI + store | Stable, streaming, re-verified | `internal/artifact` |
| Provenance interface | Fail-closed; local Ed25519 profile only | `internal/provenance` |
| OSV advisories | Stable, stated-severity only | `internal/vuln` |
| Supply-chain policy | Stable, deny precedence, 25 reason codes | `internal/supplypolicy` |
| Immutable plans | Stable, digest/expiry/policy/input bound | `internal/installplan` |
| Installer mediation | Two operations, audited, no shell | `internal/installer` |
| Metadata cache | Stable, integrity-checked | `internal/cache` |
| CycloneDX SBOM | Stable, resolved-not-installed scope | `internal/sbom` |
| CLI + acceptance tests | Stable subprocess tests | `internal/cli` |

## 2. What Mission 03 must not assume

1. **That mediated install is confinement.** The child runs as the invoking user; KERNVEIL verifies
   inputs, not process behavior.
2. **That digests prove safety.** They prove byte identity with a declared source.
3. **That provenance is solved.** The default provider is unsupported; Sigstore/Fulcio/Rekor were not
   implemented.
4. **That the graph is complete because a lockfile parsed.** Completeness flags are parser-scoped.
5. **That audit is tamper-proof.** The local hash chain is tamper-evident, not externally anchored.
6. **That Linux works because it cross-compiles.** Native runtime is `NOT RUN`.
7. **That the MCP gateway mediates installs.** Phase P integration was not implemented.

## 3. Recommended Mission 03 scope

1. **OS execution boundary**: namespaces/Landlock/seccomp (Linux), job objects/AppContainer
   (Windows), with an explicit `CONFINED` mode that fails closed when unavailable.
2. **Process and network mediation** for agent-spawned package managers, replacing the current
   opt-in `install apply` path with enforced interception (requires supervisor design).
3. **Structured MCP install capabilities** with operation schemas, not name/description heuristics,
   bound to the plan/mediator.
4. **Configuration and evidence signing**: signed policy/trust store, external audit checkpoints or
   transparency anchoring (Mission 05 may own this).
5. **Real installer acceptance** on disposable environments: `npm ci` with a local registry fixture
   and `pip install --require-hashes` from a local wheelhouse, proving dispatch, failure, timeout and
   post-verify paths with actual binaries.
6. **Real provenance**: adopt maintained Sigstore verification (`sigstore-go` or pinned cosign) with
   documented trust roots, or keep provenance unsupported and remove any implication of conformance.
7. **Native Linux/macOS runtime gate** before claiming platform enforcement.

## 4. Open technical questions

- Should the artifact store move under a root-owned directory or a service account to reduce same-user
  tampering? What is the Windows equivalent given ACLs?
- How should the installer mediator handle package-manager lockfiles that the package manager itself
  rewrites during `ci`? Current input digest is checked once before dispatch.
- Where do signed policies live, and how are rotations audited without a network dependency?
- Should cache retrieval be concurrent (bounded worker pool) once multiple packages are planned, and
  what is the deduplication key across ecosystems?
- How to represent partial platform resolution (optional/platform-specific npm deps) without
  pretending the graph is complete.

## 5. Known defects and gaps to carry forward

D-02-03 coverage, D-02-04 real installer execution, D-02-05 Sigstore provenance, D-02-06 similarity
scoring, D-02-07 MCP integration, D-02-08 scanner matrix. See
`docs/verification/defect-register.md`.
