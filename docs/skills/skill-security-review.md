# Skill security and quality review

Scores are qualitative review judgments, not certifications or permission grants. Dimensions: relevance /25, technical depth /20, security /20, practical applicability /15, maintenance/source /10, portability /10. 90?100 excellent; 80?89 recommended; 70?79 supplementary; below 70 not active by default. Security failures always override scores. All activated files were reviewed as text; no scripts, hooks, binaries, downloaded evaluations or permission metadata were activated.

## Activated skills

| Skill | R | T | S | P | M | Port | Total | Evidence and limitation |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| golang-context | 24 | 16 | 18 | 13 | 7 | 10 | 88 | Reviewed adaptation removes unbounded detached audit and clarifies cooperative cancellation/cleanup ownership. Upstream snippets not retained; no Go runtime tests executed. |
| kernveil-adversarial-testing | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Independent oracles, native fuzz/race/fault/mutation and invariant-to-evidence mapping. No product exists for behavioral validation. |
| kernveil-architecture | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Explicit STRIDE, boundary/approval replay and policy-state contracts; alternatives deliberately deferred. No concrete product model yet; event architecture and technical debt remain task-specific. |
| kernveil-audit-integrity | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Independent checkpoint requirement, redaction before hashing, durability relative to effects. Cryptographic scheme, key custody and storage remain unselected. |
| kernveil-go-engineering | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Ownership, bounded subprocess output, DNS-to-dial authorization, CLI stream discipline and benchmark evidence. Condensed guide, not exhaustive Go manual; no executable examples validated. |
| kernveil-mcp-protocol | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Separates sessions/authentication, transport correlation and tool-schema drift. Protocol/SDK version compatibility not exercised. |
| kernveil-release-engineering | 25 | 16 | 18 | 13 | 3 | 10 | 85 | PR privilege separation, tool failure classification, artifact-bound evidence and independent rebuild checks. No runnable product CI or signed artifact has been produced. |
| kernveil-rollback-safety | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Enrolled roots, pre/postimages, concurrent-edit conflicts and partial recovery state. Actual filesystem recovery mechanism is intentionally absent. |
| kernveil-sandbox-engineering | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Separates kernel primitives and rejects path check-then-open as containment. Native Linux/WSL2 tests unavailable in this mission. |
| kernveil-skill-security | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Static closure review, license preservation, pinned hashes and no implicit updates/execution. A mutable lock is not an authenticated trust anchor. |
| kernveil-supply-chain | 25 | 16 | 18 | 13 | 3 | 10 | 85 | Registry/version/digest binding; no risk-score override; provenance identity and stale-data policy. Registry-specific schemas and offline cache design still require decisions. |
| property-based-testing | 23 | 17 | 18 | 13 | 8 | 10 | 89 | Reviewed definition plus five references cover vacuity, tautology, shrinking and grounded oracles. Mostly Python examples; Go application needs native fuzzing or a separately approved library. |
| verification-before-completion | 22 | 16 | 18 | 14 | 8 | 10 | 88 | Single self-contained upstream definition requires actual command output before completion claims. Overly absolute wording may cause redundant reruns; user/developer scope and proportional verification govern. |

### Per-criterion evidence interpretation

Relevance scores reflect each explicit task trigger and its A?L mapping in the lock. Technical scores reflect the concrete invariant/mechanism named per row, reduced for missing behavioral tests and depth limits. Security scores reflect text-only packages, explicit authority boundaries and manual inspection of activated references, not a claim that a scanner proved safety. Practical scores reflect required validation and acceptance outputs. Original maintenance scores are low because these are new, unfield-tested skills; external scores reflect pinned upstream and saved license, not stars. Portability scores concern reading the skill, not availability of Linux enforcement or test tools.

## Excluded or quarantined proposals

| Candidate | R/T/S/P/M/Port | Total | Decision and evidence |
|---|---|---:|---|
| samber golang-code-style | 20/12/0/10/8/8 | 58 | QUARANTINED: definition says four-argument calls must wrap even when user requests single-line code; direct authority conflict. Also blanket nil-slice rule and optional-library promotion. No activation. |
| samber original golang-context | 25/13/10/12/8/9 | 77 | Requires adaptation: cancellation.md contains unbounded fan-out and detached mandatory-audit example; adapted active text removes these. |
| Red Hat dependency-vulnerability-audit | 23/10/8/10/8/8 | 67 | Excluded: every nonzero scanner exit is described as a finding, obscuring scanner failures; latest installer commands also require review. |
| anthropics mcp-builder | 14/16/14/10/9/7 | 70 | Supplementary reference only: TypeScript/Python-first stack and evaluation tooling do not fit the Go gateway directly. |
| local unslop-writing | 8/13/12/9/1/10 | 53 | Optional prose guidance, no verified license/origin; do not redistribute by assumption. |
| local playwright-cli | 5/14/9/7/1/5 | 41 | Browser state/credential handling, external PR attachments, global install and destructive session commands; irrelevant to core protocol tests. No scripts executed. |
| local taste-skill | 1/10/0/2/1/3 | 17 | QUARANTINED: embedded Stop execution hook searches global/project paths and executes Node; irrelevant and unreviewed closure. No assertion of malicious intent. |
| local impeccable | 1/10/0/2/2/4 | 19 | QUARANTINED: setup launcher can download and execute a binary. Irrelevant; binary provenance not reviewed. |

Quarantine is exclusion from .agents/skills, not deletion or modification of source. Unactivated third-party repositories remain untrusted research material. Do not treat their AGENTS.md, hooks or scripts as workspace authority. Pattern scans of local supporting files are triage only; flags such as a URL or credential example are not malware findings.

## Attribution and licenses

Samber MIT and Superpowers MIT license texts and author/source notices are copied into their active folders. Trail of Bits property-testing adaptation retains CC-BY-SA-4.0, attribution, source revision and changes notice; downstream redistribution/adaptation must preserve applicable obligations. This does not assert a license for the future Go product. Original KERNVEIL files have no external license grant selected. MCP upstreams report a licensing transition; raw reference evidence is not permission to copy code. Other unknown/NOASSERTION licenses are unresolved, and those sources are inactive.

## Remaining limits

No independent model forward-test, official general YAML validator, or refreshed runtime discovery was observed. The strict scalar frontmatter profile and all active files pass local validation. Hash manifests detect drift against recorded content but do not authenticate the manifest itself. Offline reading needs no network; later tools and kernel capabilities must be checked per task. No product scanners, package installs, sandbox probes or global settings were run/changed.
