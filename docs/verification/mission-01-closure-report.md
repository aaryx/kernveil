# Mission 01 Closure Report

**KERNVEIL — Advanced MCP Protocol Security, Tool Integrity, Granular Authorization, Runtime
Reliability and Compatibility Engineering**

Date: 2026-11-30. Platform: Windows AMD64, `go1.27.4`, workspace-local toolchain.
Branch `main`, zero commits, whole tree untracked. Nothing was published, pushed, or committed.

---

## 1. Executive summary

Mission 01 turned the gateway from a policy-checking proxy into a protocol-aware authorization
boundary with an explicit tool-integrity model. It added five packages (catalog, fingerprint,
tooltrust, schema, capability), rewrote the gateway's `tools/call` path, extended the audit schema
to v2, added CLI tool/trust administration and policy simulation, split package-age from
version-age semantics, and produced measured evidence for fuzzing, mutation, performance, endurance,
and coverage.

Ten issues were logged during this mission (D-01-01 … D-01-10): six defects fixed with
regressions, one mitigated by measurement, and three accepted limitations. All in-scope
high/medium defects were fixed before closure. The most important were: removed tools
remained dispatchable (HIGH), and DENY rules with inverted constraint fields silently matched
unrelated calls (HIGH).

Mission 01 is **COMPLETE for Windows AMD64** with documented, non-blocking gaps: Linux/macOS native
execution not run, optional static scanners not installed, overall coverage 82.6% (below the 85%
target), and the diagnostic-sink backpressure path untested.

## 2. Initial baseline verification

Before changes: `scripts/skills/verify.ps1` PASS (20 skills / 45 files); `scripts/dev/verify.ps1`
PASS (format, build, vet, cross-builds, `-race` across 12 test packages, 77.3% coverage,
govulncheck clean); git `main` with no commits. The reported Mission 00.1 state was reproduced, not
assumed.

## 3. Skills activated and work performed

20 identifiers verified and used; see `mission-01-skill-execution-matrix.md` for the per-skill
evidence, files, and the specific outcomes they changed.

## 4. Research findings

`docs/research/mission-01-technical-research.md`. Decisions: keep the accepted protocol revision
set (do not opportunistically upgrade); reject JSON-RPC batches; capability negotiation advisory;
narrow versioned fingerprint profile instead of RFC 8785; documented schema subset instead of a
validator dependency; no policy scripting engine.

## 5. Architectural decisions

ADR-0008 (catalog + fingerprint profile), ADR-0009 (trust store + state machine), ADR-0010 (schema
subset). Updated `docs/architecture/{overview,component-boundaries,data-flow}.md`.

## 6. Protocol conformance

`docs/verification/mcp-protocol-conformance.md`. Explicit state machine
(`CREATED→INITIALIZING→INITIALIZED→READY→CLOSING→CLOSED`, plus `FAILED`), invalid transitions
rejected, batch frames rejected, null error-response id still accepted (M00.1 rule preserved),
duplicate in-flight ids rejected, unmatched responses dropped.

## 7. Capability firewall

`internal/capability` matrix with direction, support, authorization requirement, failure behaviour.
Supported: initialize, ping, tools/list, tools/call, initialized/cancelled notifications, observed
`tools/list_changed`. Denied: resources, prompts, sampling, elicitation, completion, logging,
server-initiated requests. Enforcement precedes any upstream write; 700 capability refusals in the
endurance run produced 0 upstream calls.

## 8. Server identity

`docs/security/server-identity-contract.md`. Authorization bound to configured `server_id`;
`serverInfo` untrusted; fingerprints bind server id; identical tool names on two servers remain
separate. No executable hashing, no interpreter identity, no attestation — documented.

## 9. Tool catalog

Immutable generations, bounds (tools, schema bytes, description bytes, total bytes, pages),
duplicate rejection, all-or-nothing publish, previous generation retained on failure, pagination
failure audited (`CATALOG_PAGINATION_FAILED`) and never authoritative.

## 10. Fingerprinting

`kernveil-tool-fingerprint-v1`: fixed field order, presence flags (absent ≠ null), lexical numbers,
sorted keys, significant array order, unknown members bound, strict UTF-8, bounds. Determinism
verified across calls; `FuzzComputeDeterministic` 698k executions; mutation M08 confirms server
binding.

## 11. Tool trust lifecycle

States `UNKNOWN/DISCOVERED/TRUSTED/CHANGED/REVOKED/UNAVAILABLE`. Enrollment is explicit CLI only;
exact fingerprint+profile required; no silent overwrite; revoke requires `--replace` to re-trust;
metadata change → `CHANGED` → deny; re-enrollment clears session drift.

## 12. Trust persistence

Digest-protected document, temp+`fsync`+rename, mtime/size reload for in-session revocation,
corruption/schema drift → `UNAVAILABLE`, deleted-after-existence is an error. Restart, corruption,
tamper, concurrent-access and revocation tests pass (`tool-trust-persistence.md`).

## 13. Metadata change protection

Catalog-fingerprint drift between generations emits `TOOL_METADATA_DRIFT` and, when a trusted
binding is no longer current, `TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE`. Removed tools are
denied with `TOOL_NOT_IN_CATALOG`. `TestMission01_MetadataChangeInvalidatesTrust`,
`TestMission01_ToolRemovalDenied`. Upstream can still change behaviour without metadata change —
stated as the central limitation.

## 14. Structured authorization

Policy extended with trust state, expected fingerprint, catalog generation, typed argument
constraints (enum, numeric range, string length, required/present/exact/prefix/contains/denied).
Default deny and deny precedence preserved. Simulation is marked and non-dispatching. DENY rules
with inverted constraint fields are now a configuration error.

## 15. Argument schema validation

Bounded subset with work budget; unsupported keywords refuse the schema; arguments validated before
policy and dispatch; schema-valid ≠ authorized. 0 upstream calls for schema violations.

## 16. Audit evidence improvements

Schema v2 with fingerprint, catalog generation, trust state; capability, schema, discovery, trust,
timeout, and outcome records; v1 verification preserved; pure decoder enables 308k fuzz iterations
vs 19 for the file-backed target. Redaction by key; argument digests are keyed and counts/keys are
recorded instead of raw args.

## 17. CLI improvements

`tools list|inspect|fingerprint`, `trust list|enroll|revoke`, `policy simulate`, all with `--json`
and deterministic exit codes; discovery runs a real subprocess; acceptance test proves it.

## 18. Package age semantics

Package age = first known release (conservative fallback to version time); version age = resolved
version. Distinct codes `PACKAGE_TOO_RECENT`, `VERSION_TOO_RECENT`, `METADATA_INCOMPLETE`;
`min_version_age_days` defaults to 0 to preserve M00.1 configs. Fixtures cover established package
with new version, new package, missing/future timestamps, multiple releases.

## 19. Client compatibility

`docs/compatibility/`: Codex CLI, Claude Code, Cursor, Gemini CLI, MCP Inspector — documentation
verified and configuration validated; MCP Inspector notes included; Antigravity marked NOT VERIFIED.
**No real client runtime was executed** (requires authenticated model sessions); no universal
compatibility claimed. Streamable HTTP is not supported, so HTTP-only clients need an external
bridge outside the gateway.

## 20. Security regression tests

Added: metadata change invalidation, tool removal, pagination failure/bound, capability denial,
schema violation, trust gating/revocation, identity separation, mandatory audit failure, duplicate
in-flight id, timeout outcome, monitor-mode forwarding, real-subprocess CLI discovery, deny-rule
semantics, trailing-data rejection, ready-session lifecycle. Tests assert upstream call counts, not
just error text.

## 21. Race detector

`go test -race ./...` PASS across 17 test packages (15 internal + adversarial + integration);
endurance under `-race` (2,000 ops) PASS. No races reported.

## 22. Fuzzing

10 targets, ≈4.56M executions, 0 crashes (`mission-01-fuzzing-report.md`). File-backed audit target
still slow (19 execs) — measured, documented, and compensated by a pure decoder target.

## 23. Mutation testing

8 mutations, 8 compiled, **8 detected** (`mission-01-mutation-report.md`), covering trust
requirement, rule trust binding, schema gate, mandatory audit, silent overwrite, exact fingerprint,
duplicate tools, server identity binding.

## 24. Coverage

82.6% cross-package statements. Per package: capability 100.0, fingerprint 94.7, supplychain 87.0,
catalog 85.7, policy 85.0, schema 83.8, audit 83.6, protocol 79.5, tooltrust 78.4, cli 75.2,
execution 72.4, config 70.3, gateway 68.5, identity 59.1, registry 53.7.
Untested areas: gateway pagination/refresh error branches and some monitor paths; CLI output
formatting branches; registry HTTP error permutations; config default-fill edge cases. The 85%
overall and 90% security-critical targets were **not met**; no file was excluded to raise the number.

## 25. Static security findings

govulncheck: **no vulnerabilities** in the module (stdlib-only). gosec, golangci-lint, gitleaks, and
osv-scanner were **not installed or executed** in this environment; no findings are claimed from
them. No scanner rule was disabled (none ran).

## 26. Performance measurements

`mission-01-performance-report.md`. Mediated call p50 2.52 ms / p95 3.54 ms / p99 7.26 ms, mean
2.54 ms (1,000 samples). Durable audit `fsync` ≈1.13 ms dominates; catalog lookup is 0-allocation;
policy is 488 ns/op. Mission 00.1's 773.92 req/s is not comparable (different workload and no
percentiles recorded).

## 27. Endurance results

10,000 operations: 6,000 allowed / 6,000 upstream calls, 1,500 denials, 1,000 schema rejects, 700
capability rejects, 800 refreshes, 0 unexpected responses, 0 unauthorized dispatch, 16,001 audit
records chain-valid, goroutines 2→3, 21.5 s.

## 28. Platform verification

Windows AMD64: build, vet, tests, race, benchmarks, endurance executed. Linux AMD64 and Darwin AMD64:
cross-compilation PASS only. **Native Linux/macOS runtime: NOT RUN.** Windows full-path confinement:
not implemented.

## 29. Defects discovered (Mission 01)

D-01-01 CLI discovery id correlation (MEDIUM), D-01-02 removed tool dispatchable (HIGH), D-01-03
trust-invalidation evidence never emitted (MEDIUM), D-01-04 drift mark never cleared (MEDIUM),
D-01-05 inverted DENY constraints (HIGH), D-01-06 trailing-data acceptance (LOW), D-01-07 duplicate
fingerprint profiles (INFO), D-01-08 Windows permission test skip (LOW), D-01-09 coverage shortfall
(INFO), D-01-10 audit fuzz throughput (MEDIUM, mitigated).

## 30. Defects corrected

D-01-01 … D-01-06 fixed with regressions. D-01-10 mitigated by a pure decoder target. D-01-02 and
D-01-05 (both HIGH) were fixed before closure.

## 31. Remaining defects

D-01-07 (two digest profiles coexist; trust uses only the catalog profile), D-01-08 (test skipped on
Windows), D-01-09 (coverage below target). None is critical or high severity.

## 32. Security guarantees (verified)

Default-deny and deny precedence; capability default-deny; trust required for `require_trust`
rules with exact fingerprint+profile; revoked/corrupted/unknown trust never authorizes; schema
violations never dispatched; removed tools never dispatched from a complete catalog; mandatory
audit precedes dispatch; authorization request-bound; no runtime AI/ML dependency.

## 33. Security limitations (headline)

Metadata ≠ behaviour; no OS confinement; no executable/interpreter identity; trust store unsigned
and local; schema subset, not JSON Schema; cancellation is best-effort with `UNKNOWN` outcome;
stdio-only transport; diagnostic sink backpressure is the host's responsibility; local audit chain
has no external checkpoint; self-review is not an independent professional audit.

## 34. Dependency inventory

`go.mod`: `module github.com/kernveil/kernveil`, `go 1.24.0`, **no require directives**.
`go list -m all` → one line. Dev-only tooling: workspace Go toolchain, MinGW-w64, govulncheck
(pinned, outside the module graph). No ML/LLM/embedding/vector-DB dependency.

## 35. Repository state

`main`, zero commits, all files untracked; `.tools/` (toolchains, evidence logs) is workspace-local
and must not be committed; `coverage-m1.out` is a build artifact. `D:\Project\Skills` unchanged;
`skills.lock.json` unchanged; no global agent configuration touched. No publication or deployment.

## 36. Mission 02 handoff

See `docs/verification/mission-02-handoff.md`.

---

## Ratings (evidence-backed, deliberately conservative)

| Dimension | Rating | Basis |
| --- | --- | --- |
| Architecture | 7.5/10 | Clear boundaries and ADRs; duplicate digest profile remains |
| Go engineering quality | 7.5/10 | Idiomatic, stdlib-only, race-clean; some large functions in gateway |
| MCP protocol correctness | 7.0/10 | Lifecycle/matrix verified; no HTTP, no formal per-revision conformance |
| Tool integrity | 8.0/10 | Deterministic versioned fingerprints, drift detection, proven false-positive/negative cases |
| Authorization correctness | 8.0/10 | Default-deny, deny precedence, trust binding, fuzz+mutation; DENY footgun only recently closed |
| Trust lifecycle | 8.0/10 | Explicit states, exact match, corruption fails closed, revocation in-session |
| Audit durability | 8.0/10 | fsync-before-dispatch, v1/v2 verification, 16k records; no external checkpoint |
| Concurrency | 7.5/10 | Race-clean, bounded, no leak in endurance; no model checking |
| Reliability | 7.0/10 | Timeout/error/removal paths tested; pagination-error branches under-tested |
| Performance | 7.0/10 | Measured percentiles; fsync-dominated; short benchmark runs |
| Testing | 7.5/10 | 17 packages, 10 fuzz targets, 8 mutations, endurance; coverage 82.6% |
| CLI usability | 6.5/10 | Real subprocess acceptance, JSON output; limited formatting/help depth |
| Documentation | 8.0/10 | Contracts, ADRs, reports, client guides; some docs still M00-flavoured |
| Maintainability | 7.0/10 | Small packages, explicit types; identity/fingerprint duplication and gateway size |
| Platform compatibility | 5.0/10 | Windows verified only; Linux/macOS native NOT RUN |
| Release readiness | 5.0/10 | No signing/release pipeline, coverage gap, scanners missing, unsigned trust/config |

**MISSION 01 STATUS: COMPLETE (Windows AMD64).**

**MISSION 02 READINESS: CONDITIONAL GO.** Conditions: (1) run at least one native Linux execution
gate before claiming Linux support; (2) execute gosec/golangci-lint/gitleaks/osv-scanner or
explicitly accept their absence in the release decision; (3) raise gateway/CLI/registry coverage or
record the residual risk; (4) decide whether trust/config signing enters Mission 02 scope, because
installer interception without signed authority has limited value.
