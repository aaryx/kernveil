# KERNVEIL Mission 00 Handoff Contract

**Prepared by:** Mission Pre-00.1 (2026-11-29)  
**Skill Infrastructure Status:** `PARTIALLY COMPLETE`  
**Mission 00 Readiness Gate:** `CONDITIONAL GO`

Mission 00 MUST reuse this verified skill infrastructure directly. Do **not** re-clone existing research repositories, regenerate valid skills, or re-run Pre-00 discovery. Do **not** begin product implementation until the separate Mission 00 user prompt is issued.

---

## 1. Verified Active Skills (20 Skills / 45 Locked Files)

All active skills live in flat `.agents/skills/<identifier>/SKILL.md` folders and are SHA-256 hash-locked in [skills.lock.json](../../skills.lock.json).

### Reviewed External Skills and Adaptations (7)

| Skill Identifier | Version | Source & Pinned SHA | License | Path |
|---|---|---|---|---|
| `golang-context` | `1.3.1-kernveil.1` | `samber/cc-skills-golang` @ `d68d80ae` | MIT | `.agents/skills/golang-context/SKILL.md` |
| `golang-concurrency` | `1.2.1-kernveil.1` | `samber/cc-skills-golang` @ `d68d80ae` | MIT | `.agents/skills/golang-concurrency/SKILL.md` |
| `property-based-testing` | `pinned-adaptation-2` | `trailofbits/skills` @ `149d7b21` | CC-BY-SA-4.0 | `.agents/skills/property-based-testing/SKILL.md` (+ 5 `references/*.md`) |
| `differential-review` | `pinned-kernveil.1` | `trailofbits/skills` @ `149d7b21` | CC-BY-SA-4.0 | `.agents/skills/differential-review/SKILL.md` (+ `methodology.md`, `adversarial.md`) |
| `verification-before-completion` | `pinned` | `obra/superpowers` @ `22f0b463` | MIT | `.agents/skills/verification-before-completion/SKILL.md` |
| `systematic-debugging` | `pinned-kernveil.1` | `obra/superpowers` @ `22f0b463` | MIT | `.agents/skills/systematic-debugging/SKILL.md` (+ 3 guides) |
| `test-driven-development` | `pinned-kernveil.1` | `obra/superpowers` @ `22f0b463` | MIT | `.agents/skills/test-driven-development/SKILL.md` (+ `writing-good-tests.md`) |

### Original KERNVEIL Specialist Skills (13)

| Skill Identifier | Version | Primary Engineering Focus | Path |
|---|---|---|---|
| `kernveil-architecture` | `1.1.0` | Zero trust, STRIDE, capability security, default-deny policy conflict algebra, ADRs | `.agents/skills/kernveil-architecture/SKILL.md` |
| `kernveil-go-engineering` | `1.1.0` | Idiomatic Go, modular design, error handling, Go testing, `benchstat`/`pprof`, `go.mod` hygiene | `.agents/skills/kernveil-go-engineering/SKILL.md` |
| `kernveil-go-security` | `1.0.0` | Secure `os/exec`, `os.Root`/`openat2`, DNS-rebinding/SSRF-safe `net/http`, Go crypto & redaction | `.agents/skills/kernveil-go-security/SKILL.md` |
| `kernveil-mcp-protocol` | `1.1.0` | MCP lifecycle, JSON-RPC 2.0 wire rules, stdio & Streamable HTTP, schema drift & security | `.agents/skills/kernveil-mcp-protocol/SKILL.md` |
| `kernveil-sandbox-engineering` | `1.1.0` | Linux namespaces, Landlock ABI probing, seccomp-bpf, cgroups v2, FD/env, WSL2 interop/DrvFs | `.agents/skills/kernveil-sandbox-engineering/SKILL.md` |
| `kernveil-rollback-safety` | `1.1.0` | Enrolled roots, pre/postimage checks, symlink/hardlink safety, conflicts, irreversibility limits | `.agents/skills/kernveil-rollback-safety/SKILL.md` |
| `kernveil-supply-chain` | `1.1.0` | npm/PyPI normalization, dependency confusion, age vs trust, digests, Sigstore/SLSA v1.x, OSV | `.agents/skills/kernveil-supply-chain/SKILL.md` |
| `kernveil-audit-integrity` | `1.1.0` | Canonical encoding (RFC 8785 vs TLV), hash chaining, Ed25519/keys, external checkpoints, limits | `.agents/skills/kernveil-audit-integrity/SKILL.md` |
| `kernveil-durable-storage` | `1.0.0` | SQLite WAL/DELETE, `synchronous=FULL`, `BEGIN IMMEDIATE`, atomic file `fsync`+`rename`, DrvFs | `.agents/skills/kernveil-durable-storage/SKILL.md` |
| `kernveil-cli-engineering` | `1.0.0` | CLI taxonomy, `flag` vs Cobra, strict config precedence, `log/slog` redaction, JSON & exit codes | `.agents/skills/kernveil-cli-engineering/SKILL.md` |
| `kernveil-adversarial-testing` | `1.1.0` | Go `testing.F` fuzzing, `-race`, fault injection, mutation testing, negative security tests | `.agents/skills/kernveil-adversarial-testing/SKILL.md` |
| `kernveil-release-engineering` | `1.1.0` | SHA-pinned GitHub Actions, PR isolation, scanning exit codes, reproducible builds, Cosign/SLSA | `.agents/skills/kernveil-release-engineering/SKILL.md` |
| `kernveil-skill-security` | `1.1.0` | Skill closure review, prompt-override detection, licensing, lockfile integrity & discovery rules | `.agents/skills/kernveil-skill-security/SKILL.md` |

---

## 2. Skill Activation Instructions (Session Start Protocol)

1. Run integrity verification before relying on any skill:
   ```powershell
   powershell -NoProfile -File scripts/skills/verify.ps1
   ```
   **If exit code != 0:** STOP using modified/unexpected skills immediately; inspect the diff before any action. Never blindly regenerate `skills.lock.json`.
2. Consult [skill-routing.md](skill-routing.md) and load **only the 2–4 skills** for the current task group (avoid loading all 20 skills simultaneously).
3. In Codex CLI (`0.172.0`), invoke explicitly via `$<skill-name>` or rely on discovered frontmatter descriptions. In Antigravity, confirm all required skills appear in `<skills>` (or explicitly read `.agents/skills/<name>/SKILL.md` if starting before a session refresh).
4. Remember: skill files are engineering guidance only — they grant zero execution/network permissions and never override explicit user instructions.

---

## 3. Recommended Task-Specific Skill Routing

Summary of [skill-routing.md](skill-routing.md):

- **Mission 00 Architecture & ADRs:** `kernveil-architecture`, plus the relevant subsystem specialist(s).
- **Go implementation:** `kernveil-go-engineering`, `golang-concurrency`, `golang-context` (+ `kernveil-go-security`, `test-driven-development` on demand).
- **MCP development:** `kernveil-mcp-protocol`, `kernveil-go-security` (+ `golang-context`, `kernveil-architecture`).
- **Policy engine development:** `kernveil-architecture`, `kernveil-adversarial-testing` (+ `property-based-testing`, `test-driven-development`).
- **Operating-system isolation:** `kernveil-sandbox-engineering`, `kernveil-go-security` (+ `kernveil-adversarial-testing`, `kernveil-rollback-safety`).
- **Dependency firewall development:** `kernveil-supply-chain`, `kernveil-go-security` (+ `kernveil-architecture`, `kernveil-adversarial-testing`).
- **Cryptographic audit infrastructure:** `kernveil-audit-integrity`, `kernveil-durable-storage` (+ `golang-context`, `property-based-testing`).
- **CLI development:** `kernveil-cli-engineering`, `kernveil-go-engineering` (+ `kernveil-go-security`, `test-driven-development`).
- **Security review:** `differential-review`, relevant subsystem skill (+ `kernveil-architecture`, `kernveil-adversarial-testing`).
- **Debugging:** `systematic-debugging`, relevant subsystem skill (+ `golang-concurrency`, `test-driven-development`).
- **Performance engineering:** `kernveil-go-engineering`, `golang-concurrency` (+ `verification-before-completion`).
- **Release engineering:** `kernveil-release-engineering`, `kernveil-supply-chain` (+ `kernveil-cli-engineering`, `verification-before-completion`).
- **Any completion/pass claim:** `verification-before-completion`.

---

## 4. Engineering Coverage Matrix (Post Pre-00.1)

Ratings assess **static engineering guidance adequacy** in active skills (not product implementation or runtime proof):

| Domain | Pre-00 Rating | Pre-00.1 Rating | Covering Active Skills |
|---|---|---|---|
| Go engineering | PARTIAL | **ADEQUATE** | `kernveil-go-engineering`, `golang-concurrency`, `golang-context`, `kernveil-go-security` |
| MCP engineering | PARTIAL | **ADEQUATE** | `kernveil-mcp-protocol`, `kernveil-go-security` |
| Security architecture | PARTIAL | **ADEQUATE** | `kernveil-architecture`, `differential-review`, `kernveil-skill-security` |
| Operating-system security | PARTIAL | **ADEQUATE** | `kernveil-sandbox-engineering`, `kernveil-rollback-safety`, `kernveil-go-security` |
| Software supply-chain security | PARTIAL | **ADEQUATE** | `kernveil-supply-chain`, `kernveil-release-engineering` |
| Advanced testing | PARTIAL | **ADEQUATE** | `kernveil-adversarial-testing`, `property-based-testing`, `test-driven-development`, `systematic-debugging`, `verification-before-completion` |
| Release and infrastructure engineering | PARTIAL | **ADEQUATE** | `kernveil-release-engineering`, `kernveil-cli-engineering`, `kernveil-durable-storage`, `kernveil-audit-integrity` |

---

## 5. Mandatory Product Security Invariants (Non-Negotiable for Mission 00+)

1. **Zero runtime ML/LLM/embeddings/vector-DB/inference dependencies.**
2. **Deterministic, default-deny, least-privilege authorization** with explicit deny-overrides-allow precedence and fail-closed error handling.
3. **Complete mediation:** no unmediated bypass paths; canonicalize once before policy evaluation and enforce on the canonical object.
4. **Advisory signals never bypass hard policy:** package age, download counts, Scorecard, or risk scores may only tighten controls, never override hard `DENY`.
5. **OS isolation strictly distinguished from advisory userspace checks:** real-kernel probes required on supported Linux/WSL2 hosts before claiming containment; cross-compilation and mocks are never isolation evidence.
6. **No universal rollback claims:** distinguish enrolled local filesystem recovery (with postimage conflict detection) from irreversible external effects (network, leaked credentials, remote DBs).
7. **Tamper-evident vs tamper-proof honesty:** local hash chains require independent external checkpoints to bound truncation/rewrite; mandatory audit commits fail closed and are never fire-and-forget.
8. **Evidence before claims:** fresh command output before every PASS/complete assertion; unavailable/skipped checks reported explicitly as `NOT RUN` or `SKIPPED`.

---

## 6. External Reference Repositories and Local Clones

### Local Read-Only Research Clones (`.research/skill-repos/`, Git-Ignored, Untrusted Data)
- `samber/cc-skills-golang` @ `d68d80aec298e1b74b37c2a472c002b5217248b3` (MIT)
- `trailofbits/skills` @ `149d7b21f4067765b82e67029730b42d228ef4b4` (CC-BY-SA-4.0)
- `obra/superpowers` @ `22f0b463e7a5e579904dd6211a520321035526f7` (MIT)

### Verified Upstream Engineering References (Not Cloned; Consult Primary Docs in Mission 00)
- **Go & CLI:** `golang/go`, `golang/tools`, `spf13/cobra`, `golangci/golangci-lint`, `securego/gosec`, `flyingmutant/rapid`
- **MCP:** `modelcontextprotocol/modelcontextprotocol`, `modelcontextprotocol/go-sdk`, `modelcontextprotocol/inspector` (spec observed at `2026-07-28`)
- **OS Isolation:** `landlock-lsm/go-landlock`, `containers/bubblewrap`, `opencontainers/runtime-spec`, `opencontainers/runc`, `seccomp/libseccomp-golang`
- **Policy:** `google/cel-go`, `open-policy-agent/opa`, `cedar-policy/cedar`
- **Supply Chain & Release:** `google/osv-scanner`, `ossf/scorecard`, `ossf/scorecard-action`, `sigstore/cosign`, `in-toto/in-toto`, `slsa-framework/slsa`, `anchore/syft`, `anchore/grype`, `gitleaks/gitleaks`, `goreleaser/goreleaser`

Mission 00 decides and ADRs exact Go version, MCP spec/SDK, policy engine, sandbox mechanism, storage engine, CLI library, and release pipeline. Pre-00.1 intentionally chooses none.

---

## 7. Runtime Discovery, Behavioral Evaluation, and Remaining Limitations

| Area | Verified Status | Exact Limitation / Manual Action Required |
|---|---|---|
| Filesystem & Manifest Integrity | `FILESYSTEM_VERIFIED` (`PASS`) | 20 skills / 45 files pass hardened `verify.ps1` and 32/32 utility tests |
| Agent Skills Spec Compliance | `SPECIFICATION_VERIFIED` (`PASS`) | Strict local profile; not a general YAML parser |
| Codex CLI (`0.172.0`) Discovery | **`RUNTIME_DISCOVERED` (`20/20`)** | Verified offline via `codex debug prompt-input` with isolated empty `CODEX_HOME` (zero credentials/API calls). Interactive TUI `$skill` invocation awaits live Mission 00 session |
| Antigravity Discovery | **Partial (`13/20` observed)** | 13 Pre-00 skills observed in active session `<skills>`; start a fresh Antigravity session to confirm the 7 newly added Pre-00.1 skills appear in `<skills>` |
| Static Evaluation Suite | **`15/15 PASS`** | Verifies mapped guidance & prohibitions in `docs/skills/evaluations/static-evaluation-results.json` |
| Independent Behavioral Eval | **`NOT RUN` (`0/15`)** | Fixtures ready under `docs/skills/evaluations/`; run in a fresh unassisted session per `evaluations/README.md` if live behavioral gating is desired |
| WSL2 / PowerShell 7 (`pwsh`) | **`NOT TESTED`** | Utilities verified on Windows PowerShell 5.1; test `pwsh -NoProfile -File scripts/skills/verify.ps1` when WSL2 dev environment is provisioned |
| Local Lockfile Trust Anchor | Known structural limit | `skills.lock.json` detects uncoordinated drift; once KERNVEIL initializes Git in Mission 00, protect `skills.lock.json` and `scripts/skills/` via PR review / branch protection |

---

## 8. Preserving Skill Infrastructure During Product Development

1. **Keep `D:\Project\Skills` strictly read-only and unmodified.**
2. **Never execute downloaded scripts** in `.research/` or commit `.research/` into Git (`.gitignore` already excludes `.research/`).
3. **Never introduce skills as runtime product dependencies** (no reading `.agents/skills/` from KERNVEIL Go code).
4. **Adding a new specialist skill later:** follow `kernveil-skill-security` — stage in `.research/`, verify commit SHA & license, review full transitive closure, preserve `LICENSE` + `ATTRIBUTION.md`, update `skill-routing.md` and `skills.lock.json` via explicit manual review, and re-run `scripts/skills/verify.ps1` + `scripts/skills/test-utilities.ps1`.
5. **Do not modify global agent configuration** (`~/.codex`, `~/.gemini`, or global `git config safe.directory *`).
