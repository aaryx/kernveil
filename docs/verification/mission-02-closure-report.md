# Mission 02 — Closure Report

**Mission:** Deterministic Software Supply-Chain Firewall, Slopsquatting Prevention, Dependency
Resolution Security, Artifact Integrity, Provenance and Controlled Installer Mediation.
**Date:** 2026-12-01. **Platform:** Windows AMD64. **Go:** workspace toolchain (go.mod `go 1.24.0`).

**MISSION 02 STATUS: PARTIALLY COMPLETE**
**SUPPLY-CHAIN ENFORCEMENT STATUS: PARTIALLY ENFORCED**
**MISSION 03 READINESS: CONDITIONAL GO**

Reasons for "partially": real `npm ci` / `pip install` execution was not performed; Sigstore/SLSA
attestation verification is unsupported by default; MCP-to-installer integration (Phase P) is a
documented design, not an implementation; coverage targets were missed; several optional scanners
were not executed.

## 1. Executive summary

Mission 02 turns the Mission 01 metadata gatekeeper into an end-to-end, deterministic package
security pipeline: ecosystem-aware identities, bounded registry clients, exact-version-only policy,
lockfile-based dependency graphs with explicit completeness, streaming artifact digest verification
with a content-addressed store, a fail-closed provenance provider, OSV advisory classification, a
strict policy engine with deny precedence, immutable installation plans, and an audited installer
mediator that never shells out and never dispatches on a failed precondition.

All 28 Go test packages pass under `-race`; `verify.ps1` passes end to end; 2,482,831 fuzz
executions produced zero crashes; 10/10 Mission 02 mutations and 8/8 preserved Mission 01 mutations
were detected; policy evaluation is sub-microsecond at the median. Enforcement is real only on the
mediated plan→installer path; it is not OS confinement and does not intercept other installs.

## 2. Verified initial state

Independently reproduced before changes: `verify.ps1` PASS (gofmt, build, vet, cross-builds, race
suite, coverage 82.6%, govulncheck clean, skills 20/45 PASS); `go.mod` with no requirements; zero
git commits; `cmd/kernveil` not ignored. Baseline log: `.tools/evidence/mission02-baseline-verify.log`.

## 3. Git baseline

Branch `main`, **zero commits**, entire tree untracked; no remote configured. No commit was created
because local commit authorization was not explicitly granted. `.gitignore` excludes `.tools/`,
`.gocache/`, `.research/`, `.artifacts/`, `coverage.out`, binaries, `*.test`, `*.prof`, `*.out`, and
`.kernveil-audit/`. Intended baseline contents: all product source, docs, scripts, configs, tests,
`skills.lock.json`; excluded: toolchains, caches, coverage profiles, built binaries. The pre-existing
Mission 01 state was preserved non-destructively (no stash/reset/checkout).

## 4. Skills activated

20 registered skills / 45 integrity-locked files; `verify.ps1` PASS, `test-utilities.ps1` 32/32 PASS.
Central library `D:\Project\Skills` untouched. Per-skill activities:
`docs/verification/mission-02-skill-execution-matrix.md`.

## 5. Work performed by skill

Summarized in the matrix; primary implementation ownership: `kernveil-supply-chain` (identity,
registry, graph, policy, plan), `kernveil-go-security` (HTTP/digest/subprocess), `golang-concurrency`
(cache/race), `kernveil-durable-storage` (atomic plan/cache), `kernveil-cli-engineering` (commands),
`kernveil-audit-integrity` (install evidence), `kernveil-release-engineering` (SBOM).

## 6. Research findings

`docs/research/mission-02-supply-chain-research.md`. Headline verified figures from Spracklen et al.,
USENIX Security 2025: 16 LLMs, 576,000 samples, 2.23M package references, 440,445 (19.7%)
hallucinations, 205,474 unique names, 43% regenerated in all 10 reruns, 58% at least once. PyPI
(PEP 503/440, JSON API, hash-checked installs) and npm (scoped names, exact semver, lock v1–v3, SRI,
lifecycle scripts) semantics were implemented only to the extent documented; no resolver parity is
claimed. Sigstore/SLSA were deliberately not reimplemented.

## 7. Architecture decisions

See `docs/architecture/supply-chain-firewall.md` and ADR-0011…ADR-0014. Key decisions: new packages
rather than rewriting Mission 01; evidence-only policy engine (no I/O); exact pins only; plan as
immutable evidence, not a bearer token; fail-closed provenance interface; two mediated installer
operations; CycloneDX 1.5 with `RESOLVED_NOT_INSTALLED` scope.

## 8–10. Identity, slopsquatting, registry verification

- `internal/pkgid`: ecosystem-specific canonicalization, EXACT-only authorization, explicit registry
  binding, purl. 88.4% package-local coverage; `FuzzParsePackageIdentity` 350,165 execs.
- Slopsquatting signals are existence/version/age/deny/metadata/provenance/advisory classifications
  with stable codes. **No name-similarity scoring** (documented; not claimed).
- Registry clients: HTTPS + host binding, bounded body/time, structured failures
  (`PACKAGE_NOT_FOUND` vs `REGISTRY_UNAVAILABLE` vs `INVALID_RESPONSE`), version-specific PyPI
  artifacts best-effort recorded in `ArtifactsError`. New failure-classification tests added.

## 11–14. Cache, resolution, graph, lockfiles

- Cache: ecosystem+registry keyed, TTL/stale window/hard expiry, negative TTL bounded, entry digest,
  corruption never a hit, eviction, concurrent access. 77.4% package-local.
- Resolution: import verified exact sets; no solver. Ranges/dist-tags/VCS/URL denied.
- Graph: npm lock v1/v2/v3 + hash-pinned requirements; nodes/edges/depth/byte bounds; cycles counted;
  duplicate identity conflicts; explicit `ClosureEstablished`/`PinnedSet` + reason. 83.7% coverage.
- A requirements file is never treated as a complete closure.

## 15–17. Artifacts, provenance, advisories

- Artifact: SHA-256/512/SRI parsing; single-pass streaming verification; strongest digest; size
  bound; content-addressed store with re-verification; host-restricted HTTPS fetcher. 74.1% coverage;
  503,193 fuzz execs; 1.8 GB/s hashing.
- Provenance: `UnsupportedProvider` default fails closed; `KeyedAttestationProvider` verifies
  Ed25519 DSSE/in-toto statements with subject-digest binding and optional predicate/builder
  restrictions. **Not Sigstore/SLSA conformant; no transparency log.**
- OSV: `POST /v1/query`, exact version; stated severity only; withdrawn flagged; provider
  unavailable/incomplete classified; no advisory ≠ safe. 81.4% coverage.

## 18. Policy engine

`internal/supplypolicy`: strict JSON (schema 1), validated bounds, deny/allow lists, separate package
and version age, digest/provenance/vulnerability requirements, registry/host/source restrictions,
closure/size/depth bounds, script prohibition, metadata freshness. All failures collected; primary
reason is the first in fixed evaluation order; deny is never overridden by allowlist or score.
98.0% cross-binary coverage reported by the union profile; 72.1% package-local (many validation
branches).

## 19. Installation plans

`internal/installplan`: schema 1, `kvp-` plan ID, canonical digest over fixed fields + graph digest,
15-minute default / 24-hour maximum lifetime, strict decode, policy-digest binding, input digest,
artifact records with declared and verified digests, `Validate`/`ValidateStrict`, atomic 0600 write.
78.8% coverage; `FuzzDecodePlan` 118,421 execs.

## 20–21. Installer mediation and script restrictions

`internal/installer` mediates exactly `npm_ci_lockfile` and `pip_install_hashes`. Preconditions:
policy, plan strict validation, `--confirm`, exact plan digest, verified store, input digest, journal.
Audit `AUTHORIZED_PRE_DISPATCH` → `DISPATCHED` → completion; failure denies before spawn. No shell;
fixed argument vector; environment allowlist; bounded lifetime; 64 KiB tails. npm adds
`--ignore-scripts` when policy forbids scripts; pip is hash-required, wheel-only, `--no-deps`.
60.9% package-local coverage (OS runner branches intentionally injected). 10 denial-matrix cases
prove zero executor invocations.

## 22. MCP integration

**NOT IMPLEMENTED.** No structured install tool capability was added to the MCP gateway; no
substring/shell-command detection was attempted. The gateway continues to mediate tool calls under
Mission 01 rules. Universal terminal/process mediation is Mission 03.

## 23–25. SBOM, CLI, audit

- SBOM: CycloneDX 1.5 from a verified plan only; purl, SHA-256/512 hashes, dependency relationships,
  properties `inventory_scope=RESOLVED_NOT_INSTALLED`, `artifact_verification`, `installation_plan`.
  Validation rejects inconsistent BOMs. 78.6% coverage.
- CLI: `package check|inspect|verify|explain`, `dependency scan|graph`, `artifact verify|store`,
  `provenance verify`, `install plan|verify|apply`, `sbom export`, `cache status|verify`; JSON and
  human output; exit codes 0/1/2/3/4; `install apply` requires `--confirm`.
- Audit: Mission 01 schema v2 preserved; new outcomes `PACKAGE_LOOKUP`, `PACKAGE_METADATA_DENIED`,
  `ARTIFACT_VERIFIED/REJECTED`, `INSTALL_PLAN_CREATED/REJECTED`; install records bind plan/policy/
  artifact digests. No credentials or raw installer output are logged.

## 26–29. Tests, adversarial, race, fuzzing

- `go test -count=1 ./...`: 27 test packages PASS (25 internal + `tests/integration` +
  `tests/adversarial`), plus `cmd/kernveil` with no test files.
- `-race ./...`: PASS.
- Fuzzing: 9 targets / 2,482,831 execs / 0 crashes (`mission-02-fuzzing-report.md`).
- Adversarial fixtures: malformed names, 404/500/timeout/oversized bodies, redirect/host violations,
  truncated/corrupt artifacts, cyclic/oversized/incomplete graphs, plan tampering/expiry/policy
  mismatch, audit/journal failures, installer timeout/cancel/unknown. Detailed in the evidence docs.

## 30–32. Mutation, coverage, scanners

- Mission 02 mutations: **10/10 detected after compilation**; two equivalent mutations investigated
  and documented. Mission 01: **8/8** re-detected.
- Coverage: **78.6%** overall cross-package (down from 82.6% because new code is larger). Package-local:
  pkgid 88.4, depgraph 83.7, provenance 84.2, vuln 81.4, installplan 78.8, sbom 78.6, cache 77.4,
  artifact 74.1, supplypolicy 72.1, cli 64.7, installer 60.9, registry 43.5, gateway 68.5,
  supplychain 87.0. Targets of 85% overall / 90% supply-chain were **not met**; untested branches are
  named in the register.
- govulncheck: **no vulnerabilities found**. gosec: **NOT RUN as a completed scan** — pinned
  v2.21.4 fails to build under the Go 1.27 toolchain (`x/tools` tokeninternal), and `@latest`
  (v2.30.0) descended into toolchain/module-cache packages and was stopped at a bounded 10-minute
  limit without producing a findings report (log: `.tools/evidence/mission02-gosec.log`).
  golangci-lint, gitleaks, osv-scanner: **NOT RUN** (not installed).

## 33–34. Performance and endurance

- Policy evaluation: 537 ns/op, 136 B, 4 allocs; p50 527 ns / p95 1.43 µs / p99 1.59 µs.
- Artifact SHA-256: 1,815.75 MB/s. Plan digest: 56.7 µs, 25.6 KB. 200-node lock parse: 1.055 ms.
- Endurance: 10,000 policy decisions, 5,000 allow / 5,000 deny expected and observed, 0 incorrect,
  1.37 ms, goroutines 2→2 (`mission-02-endurance-report.md`). This is **policy-only**; no 10k
  mediated-install endurance claim.

## 35. Platform verification

Windows AMD64 build/tests/live CLI subprocess acceptance: PASS. `linux/amd64`, `darwin/amd64`,
`windows/amd64` cross-builds: PASS. Native Linux/macOS execution: **NOT RUN**. Real npm/pip tooling:
not exercised. Package ecosystem support ≠ package manager installed ≠ mediated install verified.

## 36–38. Defects

See `docs/verification/defect-register.md` (Mission 02 section). No confirmed critical/high in-scope
defect remains open. Open items are scope/evidence gaps: real installer execution (D-02-04),
Sigstore provenance (D-02-05), similarity scoring (D-02-06), MCP integration (D-02-07), coverage
(D-02-03), scanners (D-02-08). D-01-07 is closed as intentional cryptographic domain separation.

## 39. Runtime dependencies

`go list -m all` returns only `github.com/kernveil/kernveil`. Zero external runtime modules; no ML,
LLM, embeddings, vector DB, cloud requirement, or paid API. Fuzz/scanner downloads live in the module
cache under `.gocache` and are not runtime dependencies or committed toolchains.

## 40–41. Guarantees and limitations

Guarantees (within the mediated path): exact version required; digest must match declared metadata
before a plan can verify; policy deny precedence; modified/expired/policy-mismatched plans cannot
authorize; changed install input blocks dispatch; mandatory audit precedes spawn; denied operations
invoke no installer; unsupported provenance/registry states fail closed; SBOM scope is labeled.

Limitations: not OS confinement; same-user store/policy/journal tampering; no Sigstore; no name
similarity; no MCP integration; no live registry stress; no real package manager run; incomplete
coverage/scanner matrix; Windows-only runtime verification. Full list:
`docs/security/limitations.md`.

## 42. Mission 03 handoff

See `docs/verification/mission-03-handoff.md`: OS-level execution boundary, process/network
mediation, signed configuration/checkpoints, real Linux runtime, and real installer acceptance are
the prerequisites for stronger enforcement claims.

## Scorecard (evidence-based, not inflated)

| Dimension | Assessment |
| --- | --- |
| Architecture | Strong: explicit boundaries, evidence-only evaluation, no circular authority |
| Go engineering | Strong: stdlib-only, structured errors, bounded resources, race-clean |
| Supply-chain security | Good within scope; resolver/provenance/MCP gaps cap it |
| Slopsquatting detection | Partial: deterministic existence/age/deny signals, no similarity |
| Package identity | Strong for exact pins; intentionally no range semantics |
| Dependency graph correctness | Good for supported formats; closure honesty enforced |
| Artifact verification | Strong: streaming, multi-algorithm, store re-verification |
| Provenance verification | Narrow local profile only; default unsupported |
| Installer mediation | Good authorization design; real execution unverified |
| Authorization/audit | Strong: pre-dispatch evidence, non-dispatch on denial |
| Concurrency | Adequate: race-clean, bounded; registry retrieval sequential |
| Performance | Strong for policy/hashing; network path unmeasured |
| Reliability | Good; explicit unknown outcomes |
| Test quality | Good unit/adversarial/mutation; coverage uneven |
| Developer experience | Good CLI/JSON/exit codes; some commands require many flags |
| Maintainability | Good package separation; two audit/fingerprint profiles documented |
| Documentation | Extensive and evidence-linked; avoids conformance overclaims |
| Release readiness | Conditional: Windows-verified, Linux/runtime/real-install pending |
