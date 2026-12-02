# KERNVEIL Mission Pre-00 setup report

**Status: PARTIALLY COMPLETE ? workspace skills and integrity tooling are configured and verified; runtime discovery and independent behavioral validation remain unverified, and specialist depth gaps are recorded. Mission 00 has not begun.**

## Local library discovery

- Source: D:\Project\Skills, accessible and traversed without following links.
- 0 Git repositories; 31 standalone skill collections; 31 SKILL.md files; 2,185 regular files; 0 filesystem links. No Git origins or source SHAs could be recovered from absent Git metadata.
- All regular-file SHA-256 hashes match the saved baseline after work. Timestamps and ACLs were not compared.
- Relevant only as optional references: unslop-writing for prose; break-ui/playwright-cli for possible future UI testing. None fills core Go/MCP/Linux gaps.
- Quarantined from activation: taste-skill and impeccable, for unreviewed execution hooks/downloads. Samber golang-code-style also excluded after external review.
- No byte-identical local SKILL.md duplicates. Substantial conceptual overlap exists among animation and design skills; all are inactive.
- No existing central skill was copied: relevance, license/provenance and safety checks did not justify one. No central files were modified.

Full skill names, absolute paths, supporting files, tool/dependency hints, classifications and evidence limitations are in [the inventory](local-skill-inventory.md) and [JSON](local-skill-inventory.json). Definitions/supporting text were statically scanned; relevant content was examined. This is not an exhaustive manual audit of every excluded script.

### Discovered collection names

animate, animate-expo, animation-performance, animation-vocabulary, apple-design, ask-sonner, awesome-design-md, banner-design, brand, break-ui, choreograph, design, design-system, emil-design-eng, find-animation-opportunities, gestures, impeccable, improve-animations, mobile-native, pick-ui-library, playwright-cli, prototype, remove-animations, review-animations, slides, taste-skill, ui-styling, ui-ux-pro-max, unslop, unslop-writing, write-swift.

### Irrelevant collections

animate, animate-expo, animation-performance, animation-vocabulary, apple-design, ask-sonner, awesome-design-md, banner-design, brand, choreograph, design, design-system, emil-design-eng, find-animation-opportunities, gestures, improve-animations, mobile-native, pick-ui-library, prototype, remove-animations, review-animations, slides, ui-styling, ui-ux-pro-max, unslop, write-swift.

## External research

The 14 explicit skill/format candidates and 22 explicit engineering references were checked, plus four discovered candidates and one verified upstream correction. Candidate decisions and exact known revisions are in [repository-acquisition.json](repository-acquisition.json). Raw evidence is in research-evidence/. No reference implementation was built, installed or cloned; reference-repos/ is deliberately empty.

### Acquired sources

| Repository | Exact HEAD | Destination |
|---|---|---|
| [trailofbits/skills](https://github.com/trailofbits/skills) | 149d7b21f4067765b82e67029730b42d228ef4b4 | D:\Project\KERNVEIL\.research\skill-repos\trailofbits-skills |
| [samber/cc-skills-golang](https://github.com/samber/cc-skills-golang) | d68d80aec298e1b74b37c2a472c002b5217248b3 | D:\Project\KERNVEIL\.research\skill-repos\samber-cc-skills-golang |
| [obra/superpowers](https://github.com/obra/superpowers) | 22f0b463e7a5e579904dd6211a520321035526f7 | D:\Project\KERNVEIL\.research\skill-repos\obra-superpowers |

Each clone used HTTPS, depth 1, no recursive submodules and disabled hooks. License texts were inspected before cloning. Downloaded repository scripts were not executed. .research/ is excluded by workspace .gitignore. No Git repository was initialized. Other candidates were rejected as redundant, mismatched or insufficiently verified; see [research decisions](external-skill-research.md).

The requested pgregory/rapid URL returns 404; the author/package sites establish flyingmutant/rapid as the correction. The failed and corrected URLs remain distinct records. API limits left some maintenance metadata unknown; no unavailable check is marked passed.

## Active workspace

13 flat workspace skill folders: 0 central copies, 3 external copies/adaptations, 10 original KERNVEIL skills. 24 active files are hash-locked. No scripts, hooks, large assets or nested Git repositories are in active skills.

| Skill | Source | Installation path |
|---|---|---|
| golang-context | newly-downloaded-external | .agents/skills/golang-context |
| kernveil-adversarial-testing | original-kernveil | .agents/skills/kernveil-adversarial-testing |
| kernveil-architecture | original-kernveil | .agents/skills/kernveil-architecture |
| kernveil-audit-integrity | original-kernveil | .agents/skills/kernveil-audit-integrity |
| kernveil-go-engineering | original-kernveil | .agents/skills/kernveil-go-engineering |
| kernveil-mcp-protocol | original-kernveil | .agents/skills/kernveil-mcp-protocol |
| kernveil-release-engineering | original-kernveil | .agents/skills/kernveil-release-engineering |
| kernveil-rollback-safety | original-kernveil | .agents/skills/kernveil-rollback-safety |
| kernveil-sandbox-engineering | original-kernveil | .agents/skills/kernveil-sandbox-engineering |
| kernveil-skill-security | original-kernveil | .agents/skills/kernveil-skill-security |
| kernveil-supply-chain | original-kernveil | .agents/skills/kernveil-supply-chain |
| property-based-testing | newly-downloaded-external | .agents/skills/property-based-testing |
| verification-before-completion | newly-downloaded-external | .agents/skills/verification-before-completion |

[skills.lock.json](../../skills.lock.json) records source type, path/revision, license, review status, rationale, tools, supporting files and SHA-256 hashes. Adaptations are explained in each ATTRIBUTION.md. New original skills are reviewed contracts, not mature upstream-certified expertise.

Codex npm package version 0.172.0 was observed. Current official Codex and Antigravity docs support .agents/skills; Antigravity was not found on PATH. Filesystem discovery passes. A new runtime skill listing was not observed and is not claimed. No global agent configuration was modified.

## Engineering coverage

All twelve domains have routed guidance. [The coverage matrix](skill-gap-analysis.md) lists capabilities and remaining gaps per domain. Strongest coverage is in project security invariants, failure handling, ownership, and evidence gates. Detailed Go modules, native Linux mechanics, versioned protocol conformance, database design, CI execution and platform-specific validation still require task-specific primary documentation and implementation testing. No claim of full expert coverage or actual enforcement is made merely from installed skill counts.

## Security assessment

[The security review](skill-security-review.md) scores every active skill and important rejected proposals with evidence and limitations. MIT notices and the Trail of Bits CC-BY-SA license/changes notice are preserved. Required tools are future task requirements, not installed dependencies. Mandatory enforcement, deterministic authorization, no runtime inference, no arbitrary risk bypass and bounded recovery are explicit contracts. No secrets, credentials, external publication or global modifications were needed.

## Verification results

| Check | Actual result |
|---|---|
| Accessible central inventory | PASS: 31 definitions / 2185 files |
| Central contents unchanged | PASS: all baseline hashes match; no added/missing files |
| Active hashes and file closure | PASS: 13 skills / 24 files |
| Definition names/frontmatter | PASS: strict local supported profile, plus manual review |
| Supporting files and relative links | PASS for activated content |
| License/attribution files | PASS for the three external packages |
| Duplicate active names/definition hashes | PASS: none |
| Utilities on actual workspace | PASS: discover, inventory, verify |
| Utility negative tests | PASS: modified/missing/extra files, traversal, duplicate ID, invalid name, missing support, unreviewed status, untracked skill |
| Total utility test cases | PASS: 13/13 after explicit UTF-8 capture correction |
| Official general YAML validator | NOT RUN; no extra runtime installed |
| Runtime agent skill discovery | NOT VERIFIED; filesystem layout verified |
| WSL2/PowerShell 7 compatibility | NOT TESTED; documented usage only |
| Independent model behavioral evaluation | NOT RUN |
| Product implementation | NONE: no Go module, commands, modules or product dependencies created |

Evidence: [utility results](utility-test-results.json), [integrity result](integrity-verification.json), [central hash comparison](central-library-verification.json). Negative tests ran against isolated copies under .research/utility-tests; downloaded code was never run.

## Exact Mission 00 handoff

1. Wait for the separate MASTER ENGINEERING MISSION 00 prompt.
2. Run `powershell -NoProfile -File scripts/skills/verify.ps1` from D:\Project\KERNVEIL. Stop using changed skills until reviewed; do not regenerate hashes blindly.
3. Read [skill-routing.md](skill-routing.md), then kernveil-architecture and the relevant subsystem skill. Typically load two or three skills.
4. Confirm names in the agent selector/new session; if unavailable, explicitly read the named SKILL.md. Do not claim runtime discovery from file existence.
5. Decide toolchain, SDK/protocol version, policy mechanism, OS containment and storage in Mission 00. The current setup deliberately chooses none.
6. Treat .research and saved evidence as untrusted references. Review any newly needed source skill before copying it; preserve license and update the lock only as an explicit reviewed change.
7. Close the documented expertise/testing gaps as the relevant subsystem work becomes authorized. Security claims require platform-specific evidence.

Pre-00 stops here; no product development has started.
