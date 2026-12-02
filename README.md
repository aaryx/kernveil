# KERNVEIL

**Trust Nothing. Enforce Everything.**

KERNVEIL is a deterministic, zero-runtime-AI security product for autonomous AI coding agents. It
mediates MCP over stdio, verifies tool identity, requires explicit human trust for sensitive tools,
validates structured arguments, enforces default-deny policy, writes durable evidence before any
authorized call is dispatched, and (Mission 02) verifies exact package artifacts and mediates a
narrow, fully audited installer path.

Implemented in Go with **zero external runtime dependencies** (`go list -m all` returns only the
module itself).

## Implemented (Mission 01)

- **MCP mediation** (`internal/protocol`, `internal/gateway`): bounded line framing, strict JSON-RPC
  2.0 (no batches, duplicate/oversized/trailing data rejected), explicit session state machine,
  request/response correlation by canonical id, cancellation, timeouts with `UNKNOWN` outcomes.
- **Capability firewall** (`internal/capability`): direction-aware matrix. Only `initialize`,
  `ping`, `tools/list`, `tools/call`, and lifecycle notifications are supported; `resources/*`,
  `prompts/*`, `sampling`, `elicitation`, server-initiated requests, and unknown methods fail closed
  with `-32601`. Negotiation never grants authority.
- **Server identity** (`internal/gateway`): authorization is bound to the configured `server_id`.
  Upstream `serverInfo` is untrusted data. Two servers exposing the same tool name remain distinct.
- **Tool catalog** (`internal/catalog`): immutable generations, pagination bounds, duplicate
  rejection, all-or-nothing publish; failed refresh retains the previous generation.
- **Tool fingerprints** (`internal/fingerprint`): `kernveil-tool-fingerprint-v1`, SHA-256 over a
  canonical profile binding server id, name, description, input/output schema, annotations, unknown
  members, and presence flags. A documented narrower profile — **not** an RFC 8785 claim.
- **Tool trust** (`internal/tooltrust`): explicit `tools`/`trust` CLI enrollment; exact
  fingerprint+profile match; `CHANGED`/`REVOKED`/`UNAVAILABLE` cannot authorize; corruption fails
  closed; out-of-band revocation applies without restart.
- **Argument validation** (`internal/schema`): bounded JSON Schema subset (types, properties,
  required, items, enum, const, numeric/length/item bounds, pattern, `additionalProperties:false`).
  Unsupported keywords refuse the schema rather than silently ignoring constraints.
- **Deterministic policy** (`internal/policy`): default-deny, deny precedence, trust/fingerprint
  binding, typed argument constraints, stable reason codes, explanation and non-dispatching
  simulation.
- **Durable audit** (`internal/audit`): hash-chained JSONL with `fsync` **before** dispatch; schema
  v2 with fingerprint/generation/trust evidence; v1 records still verify.
- **Package metadata gatekeeper** (`internal/registry`, `internal/supplychain`): non-installing
  PyPI/npm checks with separate package-age and version-age thresholds.
- **CLI**: `version`, `doctor`, `init`, `proxy`, `tools list|inspect|fingerprint`,
  `trust list|enroll|revoke`, `policy validate|explain|simulate`, `package check`, `audit list|verify`,
  plus the Mission 02 supply-chain commands listed above.

## Implemented (Mission 02)

- **Package identity** (`internal/pkgid`): ecosystem-specific canonicalization (PEP 503 for PyPI,
  scoped validation for npm), exact-version-only authorization, explicit registry binding, purl.
  Ranges, dist-tags, VCS and URL references are classified and denied — no fake resolver.
- **Registry clients** (`internal/registry`): HTTPS + host binding, bounded size/time, strict JSON,
  structured failure classification, PyPI artifacts/dependencies and npm dist/scripts extraction.
  Version-specific artifact probes are best-effort and never authorize (`ArtifactsError`).
- **Dependency graphs** (`internal/depgraph`): npm lock v1/v2/v3 and hash-pinned requirements;
  explicit closure/pinned-set flags, cycles, duplicate-identity conflicts, size/depth bounds.
- **Artifact integrity** (`internal/artifact`): SHA-256/512 and npm SRI, single-pass streaming
  verification, strongest-algorithm result, content-addressed store, host-restricted fetcher.
- **Provenance** (`internal/provenance`): fail-closed provider; default explicitly unsupported; a
  narrow Ed25519 DSSE/in-toto profile binds a configured key to the verified artifact digest. Not
  Sigstore/SLSA conformant.
- **Advisories** (`internal/vuln`): OSV query by ecosystem/name/exact version, stated severity only,
  withdrawn/unknown/unavailable classified.
- **Supply-chain policy** (`internal/supplypolicy`): strict schema, deny precedence, package vs.
  version age, digest/provenance/vulnerability/source/closure/script/freshness rules, stable reason
  codes.
- **Immutable plans** (`internal/installplan`): digest- and policy-bound, ≤24 h, strict decode,
  install-input digest, artifact verification records.
- **Installer mediation** (`internal/installer`): exactly `npm ci` (lockfile) and hash-pinned
  wheel-only `pip install`; no shell, fixed argv, env allowlist, bounded lifetime/output, mandatory
  pre-dispatch + dispatch audit, no dispatch on any denial.
- **Metadata cache** (`internal/cache`): TTL/stale/hard expiry, integrity-checked records, corruption
  never a hit, bounded eviction.
- **SBOM** (`internal/sbom`): CycloneDX 1.5 from a verified plan, labeled
  `RESOLVED_NOT_INSTALLED`.
- **CLI**: `package check|inspect|verify|explain`, `dependency scan|graph`, `artifact verify|store`,
  `provenance verify`, `install plan|verify|apply`, `sbom export`, `cache status|verify`.

## Implemented (Mission 03)

- **Secure execution runtime** (`internal/sandbox`): a real kernel boundary on `linux/amd64`, built
  from raw syscalls with no external module. Landlock LSM (ABI ≥ 3) restricts the filesystem; user,
  pid, mount, network, ipc and uts namespaces isolate process and network view; credentials are
  dropped to one unprivileged uid; `no_new_privs` blocks setuid escalation; a documented seccomp
  denylist is defence in depth; rlimits bound CPU, memory, files, descriptors, processes and file
  size.
- **Two-phase attested launch**: stage 2 applies the controls, self-probes, and reports evidence; the
  supervisor independently verifies `/proc` status (`CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`), six
  namespace inodes and the profile digest, and only then releases the single ACK byte. The workload
  never runs before attestation, and every failure is recorded as `SANDBOX_*_FAILED` with exit `4`.
- **Strict, versioned profile** (`schema_version: 1`): duplicate/unknown keys rejected, thirteen
  mandatory controls, `/` and credential roots refused, writable roots forbidden from overlapping the
  audit journal or session state, environment as an allowlist with pinned values that the host cannot
  override, and a canonical digest recorded in the audit journal.
- **Evidence and lifecycle**: per-launch session records with boundary evidence, `session
  list|inspect|stop`, and five new audit outcomes in the existing hash-chained journal.
- **Fail closed everywhere else**: Windows, macOS and Linux without the required controls exit `2`
  with the specific missing control list. There is no silent downgrade to `GATEWAY`/`MONITOR`.

```bash
kernveil sandbox doctor --json          # measured capabilities of this host
kernveil sandbox init --workspace . --writable out --executable /bin/busybox --output run.json
kernveil sandbox validate --profile run.json
kernveil sandbox explain --profile run.json
kernveil run --profile run.json --audit .kernveil/audit.jsonl --state-dir .kernveil/sessions \
  -- /bin/sh -c 'echo confined'
kernveil session list --state-dir .kernveil/sessions
kernveil audit verify --audit .kernveil/audit.jsonl
```

`CONFINED` is available only on `linux/amd64` with Landlock ABI ≥ 3 and the required namespaces.
Verification on this repository was performed on a WSL2 kernel
(`6.6.87.2-microsoft-standard-WSL2`); native bare-metal Linux is **not yet verified**. Known limits:
`allowed_executables` authorises resolved binaries (so multi-call binaries authorise their applets),
`/proc` is not granted by generated profiles, and network isolation is namespace-based with no
in-boundary policy. Details: `docs/security/sandbox-security-contract.md` and
`docs/verification/mission-03-closure-report.md`.

## Quick start

```bash
go build -o kernveil ./cmd/kernveil
go build -o mockmcp ./testdata/mockmcp

# Discover tools and their fingerprints (launches a real stdio MCP server)
./kernveil tools list --config configs/kernveil.example.json -- ./mockmcp

# Enroll a tool explicitly (administrative action)
./kernveil trust enroll --trust .kernveil-trust/trust.json \
  --server local-workspace-mcp --tool fs_read --fingerprint <64-hex>

# Mediate a session
./kernveil proxy --config configs/kernveil.example.json -- ./mockmcp

# Verify evidence
./kernveil audit verify --path .kernveil-audit/audit.jsonl
```

Add `--json` to `tools`, `trust`, `policy`, and `audit` commands for machine-readable output.

## Status and honest limits

- **Platform:** verified on Windows AMD64. Linux/macOS builds cross-compile; native runtime
  verification is `NOT RUN`.
- **Not OS confinement.** `GATEWAY` mode mediates MCP traffic only. It does not sandbox the upstream
  process; `CONFINED` remains unimplemented.
- **Metadata ≠ behaviour.** A fingerprint proves which tool *definition* you approved. A malicious
  upstream can behave differently with identical metadata, and can act on the filesystem/network
  regardless of mediation.
- **The trust store is local and unsigned.** Anyone who can write it can enroll a tool.
- **Argument validation is a subset**, not JSON Schema conformance.
- **No human approval backend**, no remote (Streamable HTTP) transport.
- **Installer mediation is not OS confinement.** Only the exact `install apply` operation is
  mediated; terminals, other package managers and arbitrary MCP tools are not intercepted. The
  child runs with the invoking user's authority.
- **No Sigstore/SLSA verification.** The default provenance provider is explicitly unsupported and
  fails closed under a requiring policy.
- **Real `npm`/`pip` execution was not verified.** Enforcement evidence uses injected executors and
  CLI subprocess tests that never dispatch a real installer.
- Coverage is 78.6% overall; registry/CLI/installer remain below target. See
  `docs/verification/mission-02-closure-report.md` and `docs/security/limitations.md`.

## Engineering evidence

| Report | Contents |
| --- | --- |
| `docs/verification/mcp-protocol-conformance.md` | Supported profile, lifecycle, capability matrix |
| `docs/security/server-identity-contract.md` | Identity binding and non-guarantees |
| `docs/security/tool-trust-state-machine.md` | Trust states, transitions, persistence |
| `docs/security/argument-validation-contract.md` | Schema subset and bounds |
| `docs/verification/tool-integrity-evidence.md` | Fingerprint/catalog evidence |
| `docs/verification/tool-trust-persistence.md` | Restart, corruption, revocation tests |
| `docs/verification/policy-security-evidence.md` | Decision model and reason codes |
| `docs/verification/mission-01-fuzzing-report.md` | 10 targets, ≈4.56M executions |
| `docs/verification/mission-01-mutation-report.md` | 8/8 mutations detected |
| `docs/verification/mission-01-performance-report.md` | Benchmarks and latency percentiles |
| `docs/verification/mission-01-endurance-report.md` | 10,000-operation mixed workload |
| `docs/verification/mission-01-skill-execution-matrix.md` | Which skills did what |
| `docs/verification/mission-01-closure-report.md` | Full closure, ratings, defects |
| `docs/research/mission-02-supply-chain-research.md` | Verified hallucination study + ecosystem research |
| `docs/architecture/supply-chain-firewall.md` | Pipeline, packages, trust boundaries |
| `docs/security/supply-chain-threat-model.md` | Threats T1–T15, STRIDE, residual risk |
| `docs/security/package-identity-contract.md` | Identity/version/registry rules |
| `docs/security/dependency-resolution-contract.md` | Supported lockfiles and completeness |
| `docs/security/artifact-integrity-contract.md` | Digest/SRI/store/fetch rules |
| `docs/security/provenance-verification-contract.md` | Fail-closed profiles and statuses |
| `docs/security/installation-plan-contract.md` | Plan schema, lifetime, binding |
| `docs/security/installer-enforcement-boundary.md` | Exactly what is and is not mediated |
| `docs/verification/mission-02-*.md` | Fuzzing, mutation, performance, endurance, closure |
| `docs/verification/*-evidence.md` | Identity, graph, artifact, provenance, installer evidence |
| `docs/verification/mission-03-handoff.md` | Prerequisites for OS-level enforcement |
| `docs/compatibility/` | Client configuration guides with explicit status labels |

## Build, test, verify

```bash
gofmt -l internal cmd tests testdata
go build ./...
go vet ./...
go test -race ./...

# Workspace gate (Windows): formatting, build, vet, cross-builds, race suite, coverage,
# govulncheck, skill integrity
powershell -NoProfile -File scripts/dev/verify.ps1
powershell -NoProfile -File scripts/skills/verify.ps1
powershell -NoProfile -File scripts/skills/test-utilities.ps1
```

Opt-in heavy runs:

```bash
KERNVEIL_ENDURANCE=1 go test -run TestMission01_Endurance -v ./tests/integration
KERNVEIL_PERF=1 go test -run TestMission01_LatencyDistribution -v ./tests/integration
KERNVEIL_ENDURANCE=1 KERNVEIL_ENDURANCE_OPS=10000 go test -run TestMission02Endurance -v ./tests/integration
KERNVEIL_PERF=1 go test -run TestMission02PolicyLatency -v ./tests/integration
powershell -NoProfile -File scripts/dev/mission01-mutation-tests.ps1
powershell -NoProfile -File scripts/dev/mission02-mutation-tests.ps1
```

## Architecture

See `docs/architecture/overview.md`, `docs/architecture/component-boundaries.md`,
`docs/architecture/data-flow.md`, `docs/architecture/supply-chain-firewall.md`,
`docs/security/threat-model.md`, `docs/security/supply-chain-threat-model.md`, and `docs/adr/`
(ADR-0001 … ADR-0014).
