# Skill gap analysis

Baseline completed before external acquisition. No local skill supplies Go/Linux enforcement expertise. UI performance is not Go profiling; Swift concurrency is not Go concurrency; browser automation is not MCP protocol testing. No existing skill is activated pending relevance and provenance checks.

| Domain | Local coverage | Strongest local candidate | Missing capabilities | Proposed addition and rationale |
|---|---|---|---|---|
| A: Go programming and systems | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| B: MCP and protocol | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| C: Cybersecurity | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| D: Linux sandbox | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| E: Supply-chain security | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| F: Networking | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| G: Cryptography and audit | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| H: Software architecture | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| I: Testing and quality | Partially covered; requires verification | break-ui / playwright-cli | Go fuzz/race, protocol conformance, deterministic fault testing | Reviewed external engineering skills plus original project security contracts |
| J: CLI engineering | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| K: DevSecOps and release | Missing | None | All requested specialist capabilities in this domain | Reviewed external engineering skills plus original project security contracts |
| L: Engineering methodology | Partially covered; requires verification | unslop-writing | Research, planning, root-cause analysis and evidence gates | Reviewed external engineering skills plus original project security contracts |

Local overlap: animation construction/review/audit and several design systems cover similar UI concerns; excluded together. taste-skill is quarantined from activation because embedded execution hooks require review and are irrelevant. unslop-writing is useful but has no verified redistribution license. No evidence supports calling any local collection abandoned.

## Post-setup coverage

These are engineering instructions and references, not proof of subsystem implementation. Fully covered is not claimed merely because a skill mentions a topic.

| Domain | Active routing | Capabilities addressed | Remaining limitations |
|---|---|---|---|
| A: Go programming and systems | kernveil-go-engineering; golang-context | Idioms, interfaces/DI, generics, errors, context, goroutines/channels/synchronization, ownership/races, memory/resources, subprocesses, signals/shutdown, standard library, platform/performance/benchmarks | Partial: module-management deep dive and toolchain-specific validation remain; references retained, no Go environment configured. |
| B: MCP and protocol | kernveil-mcp-protocol | JSON-RPC lifecycle, client/server/proxy correlation, stdio/HTTP framing, capabilities, cancellation, schemas, tool integrity and security | Partial: published spec/SDK selection and conformance fixtures belong to implementation; not tested here. |
| C: Cybersecurity | kernveil-architecture; kernveil-adversarial-testing | Zero trust, secure design, least privilege/default deny, STRIDE, boundaries, identity/capabilities, approvals, input validation, secrets, failure and remediation evidence | Contract coverage: concrete threat model and mechanism verification await architecture; no claim of certified security. |
| D: OS and sandbox | kernveil-sandbox-engineering; kernveil-rollback-safety | Linux permissions/namespaces/Landlock/seccomp/cgroups, process/filesystem/network/environment isolation, FDs, paths/symlinks/races, WSL2 feature detection | Partial: kernel mechanics require primary-doc consultation and native test environment; no real isolation probe run. |
| E: Supply chain | kernveil-supply-chain; kernveil-release-engineering | npm/PyPI identity, slopsquatting/typosquatting/confusion, metadata, artifact/lock/transitive integrity, SBOM, Sigstore/Cosign, SLSA, Scorecard, OSV and Trusted Publishing | Contract coverage: registry and attestation format/version specifics require implementation-time research; no package tools installed. |
| F: Networking | kernveil-go-engineering; kernveil-mcp-protocol | TCP/HTTP/TLS/DNS, proxy/middleware filtering, connection lifecycle, rate/resource bounds, egress/exfiltration and secure clients | Partial: full networking expertise is referenced, not packaged as an exhaustive manual; transport tests await product. |
| G: Cryptography/audit | kernveil-audit-integrity | Hashing/signatures/randomness/identity, canonicalization, chains/checkpoints, redaction, durability, verification and key management | Contract coverage: crypto scheme/key custody/canonicalization choice remains undecided; expert review required for eventual design. |
| H: Architecture | kernveil-architecture; kernveil-audit-integrity | Modular monolith/clean boundaries/SoC, ADR/API/config/state machines, policy, failure/reliability, SQLite/transactions | Partial: event-driven design tradeoffs and concrete database design need Mission 00; no premature topology or storage choice. |
| I: Testing/quality | kernveil-adversarial-testing; property-based-testing | TDD, unit/integration/E2E, properties/fuzz/mutation/race/fault/negative/security/conformance/compatibility/performance, fixtures/determinism/evidence | Guidance covered; only skill utility tests executed. No product tests exist yet. |
| J: CLI/DX | kernveil-go-engineering; kernveil-release-engineering | Command structure/Cobra option, validation/config/logging/exits/JSON/completion/errors/onboarding/packaging/usability | Partial: detailed Cobra API and UX acceptance fixtures are later work, not generated commands. |
| K: DevSecOps/release | kernveil-release-engineering | Git review, Actions/CI permissions, gosec/govulncheck/golangci-lint/Gitleaks, dependency scans, GoReleaser, SBOM/signing/provenance/rebuild/checksum/version gates | Partial: version-pinned runnable workflows are intentionally not created in Pre-00. |
| L: Methodology | kernveil-architecture; verification-before-completion; kernveil-skill-security | Requirements/research/comparison/planning/debug/root cause/review/refactor/docs/evidence/autonomy boundaries | Partial: detailed technical-debt prioritization and independent skill behavioral validation remain. |

## Conflicts and resolution

Samber code-style overrides user formatting requests and is excluded. Its context adaptation replaces detached audit examples. Red Hat dependency audit conflates scanner errors with findings and is excluded. Generic MCP Builder uses another language stack and is excluded. No parallel Go convention packs are active. Global pre-existing skills were not modified; if one appears in the same session, task scope and user instructions still govern.
