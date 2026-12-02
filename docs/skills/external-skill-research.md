# External skill research

Research date: 2026-11-29. Local inventory and baseline gap analysis preceded network acquisition. None of the requested upstream repositories was present as a Git checkout in the central library. Three useful repositories were shallow-cloned; no submodules, installer, setup, evaluator or downloaded script ran. Public metadata, bounded README/license/selected definition files are retained in research-evidence/. Raw evidence is untrusted and is not active guidance.

API rate limits affected later metadata checks; direct upstream pages, raw files and git ls-remote supplied fallback evidence. Missing archived/pushed fields remain unknown, not passed. Exact sources and review scope are in repository-acquisition.json. Repository-level screening is not a complete audit of every unactivated skill.

## Candidate decisions

| Candidate | Kind | Decision | License evidence | Reason |
|---|---|---|---|---|
| [trailofbits/skills](https://github.com/trailofbits/skills) | skill | ACQUIRED | CC-BY-SA-4.0 | Property testing with explicit non-vacuity checks; CC-BY-SA retained. Other audit plugins remain unactivated pending supporting-file review. |
| [samber/cc-skills-golang](https://github.com/samber/cc-skills-golang) | skill | ACQUIRED | MIT | Broad Go reference; only bounded context adaptation activated. Code-style instruction to override prompts quarantined. Other skills require technical review. |
| [obra/superpowers](https://github.com/obra/superpowers) | skill | ACQUIRED | MIT | Verification-before-completion selected; mandatory orchestration/bootstrap and overlapping workflows excluded. |
| [anthropics/skills](https://github.com/anthropics/skills) | skill | REJECTED | Unknown | MCP Builder recommends TypeScript/Python and includes evaluation workflow unsuitable for this Go gateway. Skill Creator already available from installed agent; no redundant clone. |
| [RedHatProductSecurity/prodsec-skills](https://github.com/RedHatProductSecurity/prodsec-skills) | skill | REJECTED | Apache-2.0 | Reviewed dependency-vulnerability-audit incorrectly treats every nonzero scanner exit as findings. Useful incomplete-verdict idea; raw skill not activated. |
| [cosai-oasis/project-codeguard](https://github.com/cosai-oasis/project-codeguard) | skill | REJECTED | NOASSERTION | Review skill loads mutable remote main rules; exact bundled licensing and transitive rule closure not fully verified. Project contracts cover immediate need. |
| [openai/skills](https://github.com/openai/skills) | skill | REDUNDANT | Unknown | security-best-practices explicitly supports Go; threat-model workflow useful but overlapping original project-specific threat contracts. No need for another broad review router. |
| [davideimola/appsec-skills](https://github.com/davideimola/appsec-skills) | skill | REJECTED | MIT | Go audit/prove/CI workflows useful in later implementation; setup assumptions and CI asset dependency require fuller review before activation. No product CI in Pre-00. |
| [eduardo-sl/go-agent-skills](https://github.com/eduardo-sl/go-agent-skills) | skill | REDUNDANT | MIT | Actual Go CLI, architecture and DI definitions overlap selected reference and original Go contract; avoid competing Go defaults. |
| [jkeddari/go-skills](https://github.com/jkeddari/go-skills) | skill | REDUNDANT | MIT | Go concurrency/architecture/dependency definitions overlap; gopls metadata advertises latest installation. No need to activate competing collection. |
| [samber/cc-skills](https://github.com/samber/cc-skills) | skill | REJECTED | MIT | General collection includes marketing and technical writing; no demonstrated nonredundant core runtime-security capability. |
| [trailofbits/skills-curated](https://github.com/trailofbits/skills-curated) | skill | REDUNDANT | CC-BY-SA-4.0 | Curated OpenAI mirrors add a provenance hop; direct upstream preferred. ffuf web scans are not Go fuzz testing. |
| [JPeetz/agent-skills](https://github.com/JPeetz/agent-skills) | skill | REJECTED | Unknown | MCP and release candidates screened; repository-wide license unresolved and dependency closure unreviewed. Excluded rather than assuming safety. |
| [agentskills/agentskills](https://github.com/agentskills/agentskills) | skill | REDUNDANT | Apache-2.0 | Authoritative format/validation reference, not a collection. Specification consulted remotely; local strict profile validator avoids installing dependencies. |
| [modelcontextprotocol/modelcontextprotocol](https://github.com/modelcontextprotocol/modelcontextprotocol) | reference | REJECTED | Transition: Apache-2.0 new code/spec; MIT unconsented legacy; CC-BY-4.0 docs; see saved LICENSE | Reference/specification only; no product dependencies or reference clones needed |
| [modelcontextprotocol/go-sdk](https://github.com/modelcontextprotocol/go-sdk) | reference | REJECTED | Transition: Apache-2.0 new code/spec; MIT unconsented legacy; CC-BY-4.0 docs; see saved LICENSE | Reference/specification only; no product dependencies or reference clones needed |
| [modelcontextprotocol/inspector](https://github.com/modelcontextprotocol/inspector) | reference | REJECTED | Transition: Apache-2.0 new code/spec; MIT unconsented legacy; CC-BY-4.0 docs; see saved LICENSE | Reference/specification only; no product dependencies or reference clones needed |
| [landlock-lsm/go-landlock](https://github.com/landlock-lsm/go-landlock) | reference | REJECTED | MIT | Reference/specification only; no product dependencies or reference clones needed |
| [containers/bubblewrap](https://github.com/containers/bubblewrap) | reference | REJECTED | NOASSERTION | Reference/specification only; no product dependencies or reference clones needed |
| [golang/sys](https://github.com/golang/sys) | reference | REJECTED | BSD-3-Clause | Reference/specification only; no product dependencies or reference clones needed |
| [google/cel-go](https://github.com/google/cel-go) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [google/osv-scanner](https://github.com/google/osv-scanner) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [sigstore/cosign](https://github.com/sigstore/cosign) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [sigstore/sigstore-go](https://github.com/sigstore/sigstore-go) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [in-toto/in-toto](https://github.com/in-toto/in-toto) | reference | REJECTED | Apache-2.0; saved license | Reference/specification only; no product dependencies or reference clones needed |
| [ossf/scorecard](https://github.com/ossf/scorecard) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [anchore/syft](https://github.com/anchore/syft) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | reference | REJECTED | MIT | Reference/specification only; no product dependencies or reference clones needed |
| [securego/gosec](https://github.com/securego/gosec) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [golang/vuln](https://github.com/golang/vuln) | reference | REJECTED | BSD-family; inspect saved license | Reference/specification only; no product dependencies or reference clones needed |
| [golangci/golangci-lint](https://github.com/golangci/golangci-lint) | reference | REJECTED | GPL-3.0; see saved license | Reference/specification only; no product dependencies or reference clones needed |
| [spf13/cobra](https://github.com/spf13/cobra) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [pgregory/rapid](https://github.com/pgregory/rapid) | reference | BLOCKED | Unknown | Requested URL returns 404. Official https://pgregory.net/rapid/ and pkg.go.dev identify https://github.com/flyingmutant/rapid; no arbitrary fork substituted. |
| [goreleaser/goreleaser](https://github.com/goreleaser/goreleaser) | reference | REJECTED | MIT | Reference/specification only; no product dependencies or reference clones needed |
| [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock) | reference | REJECTED | Apache-2.0 | Reference/specification only; no product dependencies or reference clones needed |
| [martinholovsky/SOTA-skills](https://github.com/martinholovsky/SOTA-skills) | skill | REJECTED | Not verified; not activated | Additional discovery; no advantage established over primary references and project contracts |
| [agulli/skills-evolve](https://github.com/agulli/skills-evolve) | skill | REJECTED | Not verified; not activated | Additional discovery; no advantage established over primary references and project contracts |
| [zeroes-ones/Skills](https://github.com/zeroes-ones/Skills) | skill | REJECTED | Not verified; not activated | Additional discovery; no advantage established over primary references and project contracts |
| [modelcontextprotocol/ext-skills](https://github.com/modelcontextprotocol/ext-skills) | reference | BLOCKED | Not verified; not activated | HTTP Error 404: Not Found |
| [flyingmutant/rapid](https://github.com/flyingmutant/rapid) | reference | REJECTED | MPL-2.0 | Official correction established by https://pgregory.net/rapid/ and https://pkg.go.dev/pgregory.net/rapid; reference only |

## Format and agent discovery

Installed npm package @openai/codex reports version 0.172.0. Codex executable wrapper was found on PATH; Antigravity was not found on PATH, which does not prove it is absent from the machine. [Official Codex discovery](https://learn.chatgpt.com/docs/build-skills) and [Antigravity skills documentation](https://antigravity.google/docs/skills) support flat .agents/skills/<name>/SKILL.md. No global configuration changed. This session has no observed refreshed runtime listing of the new skills; only filesystem discovery is verified.

The [Agent Skills specification](https://agentskills.io/specification) requires name and description with length/naming constraints. Activated frontmatter uses a deliberately narrow scalar/metadata profile; the local validator is not a general YAML parser or the official skills-ref implementation. Unsupported upstream fields were omitted where adapted.

## Authoritative engineering sources consulted

- [MCP specification](https://modelcontextprotocol.io/specification/latest)
- [Go fuzz testing](https://go.dev/doc/security/fuzz/)
- [Landlock](https://docs.kernel.org/userspace-api/landlock.html)
- [seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [Traversal-resistant Go filesystem APIs](https://go.dev/blog/osroot)
- [Go context](https://pkg.go.dev/context)
- [PyPI JSON metadata](https://docs.pypi.org/api/json/)
- [npm provenance](https://docs.npmjs.com/generating-provenance-statements/)
- [SLSA](https://slsa.dev/)
- [NIST zero trust](https://csrc.nist.gov/pubs/sp/800/207/final)
- [OWASP MCP risks](https://owasp.org/projects/mcp-top-10/)
- [Canonical JSON](https://www.rfc-editor.org/rfc/rfc8785)
- [SQLite atomic commit](https://sqlite.org/atomiccommit.html)

MCP latest redirected to revision 2026-07-28 during this review. This is research evidence, not a product protocol choice. SLSA currently exposes v1.2; generic skills using an unqualified Levels 1-4 taxonomy need version-specific review. MCP repositories contain a licensing-transition notice, so a single guessed SPDX label would be misleading.

## Additional discovery

Searches covered Go/system programming, Linux isolation, MCP/AppSec, cryptography, CLI/release, fuzzing and supply-chain review. SOTA-skills supplies an actual sandbox SKILL.md but brings a large unreviewed rules closure. skills-evolve has skill-vetting guidance and sibling dependencies, but no reason to replace the focused local contract. zeroes-ones/Skills supplies a supply-chain skill with broad nonstandard metadata and version-sensitive SLSA wording. modelcontextprotocol/ext-skills is a protocol threat-model reference, not an installed skill. None was cloned or activated; license/supporting-file review remains incomplete.

The supplied pgregory/rapid GitHub URL returned 404. [The author site](https://pgregory.net/rapid/) and [Go package documentation](https://pkg.go.dev/pgregory.net/rapid) identify flyingmutant/rapid. The original failed URL and verified correction have distinct manifest records. No fork was silently substituted or installed.


## Mission Pre-00.1 Targeted Research Addendum (2026-11-29)

GitHub REST API requests hit unauthenticated `HTTP 403: rate limit exceeded`; exact `HEAD` revisions and licenses were verified directly via `git ls-remote` and `raw.githubusercontent.com/<slug>/<sha>/LICENSE*`. No additional reference repositories were cloned (reference-only).

| Candidate | Kind | Decision | Verified HEAD SHA | License evidence (raw file) | Reason |
|---|---|---|---|---|---|
| [golang/go](https://github.com/golang/go) | reference | REFERENCE-ONLY | `3fabb12ed4319bf21867d5ad5ff0032b9f21c8b1` | BSD-3-Clause (`LICENSE`) | Authoritative Go runtime/stdlib reference; no clone needed |
| [golang/tools](https://github.com/golang/tools) | reference | REFERENCE-ONLY | `03dfcdfadf4218c49f2261588045bf3f85d9df98` | BSD-3-Clause (`LICENSE`) | Authoritative Go tooling reference; no clone needed |
| [opencontainers/runtime-spec](https://github.com/opencontainers/runtime-spec) | reference | REFERENCE-ONLY | `20f948a4a944629335518533250dd719fedd73f2` | Apache-2.0 (`LICENSE`) | OCI Linux namespace/seccomp/cgroup spec reference |
| [opencontainers/runc](https://github.com/opencontainers/runc) | reference | REFERENCE-ONLY | `d0d6f097adccfb5ae23c894c811fd4bacc3e213a` | Apache-2.0 (`LICENSE`) | Linux isolation implementation reference |
| [seccomp/libseccomp-golang](https://github.com/seccomp/libseccomp-golang) | reference | REFERENCE-ONLY | `8c7c487de7c1ec966304a85a8cf5b7432c6b4dc2` | BSD-2-Clause (`LICENSE`) | Go seccomp reference; Mission 00 decides dependency |
| [cedar-policy/cedar](https://github.com/cedar-policy/cedar) | reference | REFERENCE-ONLY | `1c9d1c21da7a3af387497aa1d0126100920e8fe7` | Apache-2.0 (`LICENSE`) | Policy engine comparison reference alongside CEL/OPA |
| [slsa-framework/slsa](https://github.com/slsa-framework/slsa) | reference | REFERENCE-ONLY | `b2d82a4ee232f7a85d7311bcfe54cfa3ccdd500c` | Community Specification License 1.0 (`LICENSE.md`) | Authoritative SLSA v1.x specification reference |
| [anchore/grype](https://github.com/anchore/grype) | reference | REFERENCE-ONLY | `0dcf9a90efae5e89ef370e36575b68e29c854b51` | Apache-2.0 (`LICENSE`) | Vulnerability scanner reference alongside OSV/govulncheck |
| [ossf/scorecard-action](https://github.com/ossf/scorecard-action) | reference | REFERENCE-ONLY | `df56f2da613afd0cc697279be0dc6885df9bce34` | Apache-2.0 (`LICENSE`) | CI Scorecard workflow reference |
| [openai/skills](https://github.com/openai/skills) | skill | REDUNDANT | `49f948faa9258a0c61caceaf225e179651397431` | No root `LICENSE` file (per-skill) | Re-verified HEAD; redundant with project contracts |
| [anthropics/skills](https://github.com/anthropics/skills) | skill | REJECTED | `e4bb5d960d87126ff3b3a8af1a104b7db67560ba` | No root `LICENSE` file (per-skill) | Re-verified HEAD; TS/Python-first MCP builder |

All 15 authoritative documentation URLs (`go.dev/doc/`, `go.dev/doc/security/`, `go.dev/doc/security/fuzz/`, `pkg.go.dev/context`, `pkg.go.dev/crypto`, `modelcontextprotocol.io/specification/` -> `2026-07-28`, `docs.kernel.org/userspace-api/landlock.html`, `docs.kernel.org/userspace-api/seccomp_filter.html`, `agentskills.io/specification`, `docs.pypi.org/api/`, `docs.npmjs.com/`, `slsa.dev/`, `www.sigstore.dev/`, `osv.dev/`, `csrc.nist.gov/projects/ssdf`) returned HTTP 200 during Pre-00.1 verification.
