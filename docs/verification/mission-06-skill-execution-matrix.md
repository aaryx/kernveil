# Mission 06 Skill Execution Matrix (`M06-045`)

Per repository rules, all workspace skills in `.agents/skills/` remain integrity-verified against `skills.lock.json` (`45` files, `20` active skills, `D:\Project\Skills` untouched at `2,185` files).

| Phase / Activity | Workspace Skills Applied | Key Practices Applied |
|---|---|---|
| **Phase 06A Audit & Defect Remediation** | `kernveil-architecture`, `differential-review`, `kernveil-go-security`, `systematic-debugging`, `test-driven-development` | Fail-closed defaults, SSRF IP/redirect validation in `netguard`, `D-06-01`..`D-06-06` regression tests before/with fixes, `stage2` netpoll root-cause debugging |
| **Phase 06B Capability Closure** | `kernveil-supply-chain`, `kernveil-sandbox-engineering`, `kernveil-mcp-protocol`, `kernveil-go-engineering` | Strict `--offline` / `--no-index` cache staging, zero-ML typosquatting, SLSA v1/PEP 740 fail-closed unwrapping, cgroups v2 lifecycle + `cgroup.kill` |
| **Phase 06C Assurance Campaigns** | `kernveil-adversarial-testing`, `property-based-testing`, `golang-concurrency`, `golang-context`, `kernveil-durable-storage`, `kernveil-audit-integrity` | `32/32` fuzz targets, `7/7` single-line security mutants (`MUT-03` caught real cross-journal splice test gap), `-race` stress & goroutine convergence, `O(N)` approval caching |
| **Phase 06D CI, Docs & Gate** | `kernveil-cli-engineering`, `kernveil-release-engineering`, `verification-before-completion` | Pinning `actionlint`/`gosec`/`govulncheck`/`gitleaks` in `.github/workflows/ci.yml`, unmasked shell exit status (`set -euo pipefail`), strict observed-only verification claims |
