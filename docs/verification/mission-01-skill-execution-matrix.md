# Mission 01 Skill Execution Matrix

Verified identifiers (20) from `.agents/skills/` and `skills.lock.json`
(`powershell -NoProfile -File scripts/skills/verify.ps1` → PASS, 20 skills / 45 files).
No identifier here was invented; each maps to a real activation path.

| Skill identifier | Source path | Responsibility in this mission | Guidance actually applied | Files affected | Verification | Remaining limitation |
| --- | --- | --- | --- | --- | --- | --- |
| `kernveil-mcp-protocol` | `.agents/skills/kernveil-mcp-protocol/SKILL.md` | Lifecycle, capability negotiation, correlation, unsupported methods | Explicit state machine; advisory-only capability negotiation; batches refused; cancellation notify-only; responses never blocked by action auth | `internal/protocol`, `internal/capability`, `internal/gateway` | Conformance tests, `FuzzParseMessage` (116k), `docs/verification/mcp-protocol-conformance.md` | No HTTP transport; no formal per-revision MUST audit |
| `kernveil-architecture` | `.agents/skills/kernveil-architecture/SKILL.md` | Boundaries and ordering of the mediation pipeline | Operation-specific ordering instead of one universal chain; explicit non-goals | `docs/architecture/*`, ADR-0008..0010 | Design review; defect D-01-02 (authoritative catalog) | No formal threat-model tooling |
| `kernveil-go-security` | `.agents/skills/kernveil-go-security/SKILL.md` | Defensive parsing, bounds, subprocess safety, redaction | Strict decoders, depth/size bounds, `json.Number`, allowlisted env, no shell | `internal/schema`, `internal/fingerprint`, `internal/gateway`, `internal/config` | Bounds tests, `FuzzParseMessage`/`FuzzParseBytes`, D-01-06 | No gosec execution (see Phase U) |
| `kernveil-durable-storage` | `.agents/skills/kernveil-durable-storage/SKILL.md` | Trust persistence, atomic writes, crash consistency | temp+fsync+rename; digest-protected document; reload on mtime/size; corruption ⇒ UNAVAILABLE | `internal/tooltrust`, `internal/audit` | `tool-trust-persistence.md`, `FuzzTrustRecordDecoding`, `-race` | Single-writer assumption (lost update documented) |
| `kernveil-audit-integrity` | `.agents/skills/kernveil-audit-integrity/SKILL.md` | Schema v2, version-aware hashing, evidence scope | Domain-separated chain; v1 records still verify; pure decoder for fuzzing; no raw args | `internal/audit`, `internal/gateway` | `TestJournal_*`, `FuzzDecodeRecord` (308k), chain verified after 10k ops | No external checkpoint |
| `kernveil-cli-engineering` | `.agents/skills/kernveil-cli-engineering/SKILL.md` | `tools`, `trust`, `policy simulate` commands | Explicit syntax in usage text, `--json` output, deterministic exit codes, no advertised-but-missing command | `internal/cli` | `TestCLI_*`, `TestCLI_ToolsListAndInspectAcceptance` (real subprocess) | No shell completion; no interactive TUI |
| `kernveil-adversarial-testing` | `.agents/skills/kernveil-adversarial-testing/SKILL.md` | Negative tests proving non-dispatch | Synthetic upstream call counting; zero-call assertions for every denial class | `tests/integration`, `tests/adversarial` | `mission01_*_test.go`, endurance 0 unauthorized | No independent red team |
| `golang-concurrency` | `.agents/skills/golang-concurrency/SKILL.md` | Bounded in-flight, single-writer pipes, goroutine lifecycle | Explicit in-flight map with duplicate rejection; bounded upstream queue; cancel→shutdown ordering | `internal/gateway`, `internal/execution` | Full `-race`; endurance 2→3 goroutines | No deadlock model checker |
| `golang-context` | `.agents/skills/golang-context/SKILL.md` | Cancellation and shutdown propagation | Context-owned shutdown; timeout records `UNKNOWN` outcome | `internal/gateway` | `TestReadySession_TimeoutCompletesWithUnknownOutcome`, adversarial cancellation test | Upstream may finish work after timeout |
| `internal/policy` discipline via `kernveil-architecture` + `kernveil-go-security` | — | Deterministic authorization with trust/fingerprint/args | Deny precedence preserved; typed conditional constraints; compile-time rule validation | `internal/policy`, `internal/config` | `policy-security-evidence.md`, `FuzzPolicyEvaluate` (1.59M) | No cross-field relational rules |
| `property-based-testing` | `.agents/skills/property-based-testing/SKILL.md` | Invariants over input domains | Determinism, ordering invariance, never-allow-untrusted, idempotent normalization | 10 fuzz targets | 4.56M executions, 0 crashes | Sampling, not proof |
| `systematic-debugging` | `.agents/skills/systematic-debugging/SKILL.md` | Root-cause diagnosis of the discovered defects | Reproduce → evidence → cause → fix → regression, applied to D-01-01..06 | see defect register | Each defect has a failing-then-passing regression | No formal RCA template |
| `test-driven-development` | `.agents/skills/test-driven-development/SKILL.md` | New behaviour and regressions | Tests first for metadata change/removal; strengthened rather than weakened assertions | `tests/*`, `internal/*_test.go` | All suites pass; no skipped meaningful assertions | Fuzz corpus not committed |
| `differential-review` | `.agents/skills/differential-review/SKILL.md` | Review of changed boundaries and regressions | Re-read each rewritten path against M00 contracts (null-id, MONITOR forwarding, frame-too-large); found D-01-02/05 | `internal/gateway`, `internal/config` | Full suite + race green after fixes | Self-review, not an independent audit |
| `verification-before-completion` | `.agents/skills/verification-before-completion/SKILL.md` | Evidence before claims | Every claim in reports cites a command or test; unrun checks marked NOT RUN | all reports | final `scripts/dev/verify.ps1` | — |
| `kernveil-supply-chain` | `.agents/skills/kernveil-supply-chain/SKILL.md` | Package vs version age semantics | Distinguish first-release vs resolved-version timestamps; separate reason codes | `internal/registry`, `internal/supplychain` | `TestPackageAgeVersusVersionAge`, `TestVersionAgeReportsDistinctFields` | No provenance/installer interception |
| `kernveil-sandbox-engineering` | `.agents/skills/kernveil-sandbox-engineering/SKILL.md` | Keep confinement claims honest | No containment claimed; supervisor documented as launch control only | docs, `internal/execution` | Statements match implementation | CONFINED unimplemented |
| `kernveil-rollback-safety` | `.agents/skills/kernveil-rollback-safety/SKILL.md` | No rollback overreach | No rollback feature added; limitations state it | docs | — | Deferred |
| `kernveil-release-engineering` | `.agents/skills/kernveil-release-engineering/SKILL.md` | Gates and reproducibility | Format/build/vet/test/race/cross-build gate order; govulncheck; pinned tools | `scripts/dev`, CI docs | `verify.ps1` PASS | Optional scanners unavailable |
| `kernveil-skill-security` | `.agents/skills/kernveil-skill-security/SKILL.md` | Skill integrity unchanged | `skills.verify.ps1` PASS; `D:\Project\Skills` untouched; no lockfile edit | — | PASS 20/45 | Research evidence is untrusted data |

## How skills changed outcomes (not just labels)

- `differential-review` is what surfaced that the catalog was not authoritative (D-01-02) during the
  rewrite of `handleToolCall` — the M00 fallback path survived the refactor unnoticed.
- `systematic-debugging` stopped a "just increase the timeout" fix for D-01-01: the CLI never
  matched the response id at all, so no timeout value would help.
- `property-based-testing` produced the never-allow-untrusted invariant that now guards policy
  refactors (mutation M01/M02 both hit it).
- `kernveil-audit-integrity` drove the split between `DecodeRecord` and the file-backed verifier,
  producing the ~16,000× fuzz-iteration improvement rather than a claim.
