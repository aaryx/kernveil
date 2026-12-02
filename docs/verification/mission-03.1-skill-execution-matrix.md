# Mission 03.1 Skill Execution Matrix

**Mission:** 03.1  
**Central Skill Library (`D:\Project\Skills`):** `2,185` files, unmodified  
**Workspace Skills Verified:** `20` skills, `45` files (`scripts/skills/verify.ps1` PASS; `scripts/skills/test-utilities.ps1` `32/32` PASS)

---

## Skill Routing & Application Classification

| Skill | Classification | Concrete Artifact / Verification Impact in Mission 03.1 |
|---|---|---|
| `kernveil-architecture` | Runtime Executed / Enforced | Guided separation of `internal/runtimeexec`, host-owned audit/policy state (`HostContext`), and stage-1/stage-2 split. |
| `kernveil-go-engineering` | Runtime Executed / Enforced | Enforced shared helpers (`prepareLaunch`, `verifyBoundaryEvidence`, `pathsOverlap`), error wrapping, and `go vet`/`gofmt` discipline. |
| `kernveil-go-security` | Runtime Executed / Enforced | Drove `os.Root`-compatible path segment checks (`hasSensitiveSegment`), env stripping, FD cloexec (`3..5`), and zero `math/rand`/`InsecureSkipVerify`. |
| `kernveil-sandbox-engineering` | Runtime Executed / Enforced | Applied in `profile.go`, `hostcontext.go`, `builtin.go`, `landlock_linux.go`, `stage2_linux.go`, `handshake_linux.go`, `launcher_linux.go`. |
| `kernveil-mcp-protocol` | Runtime Executed / Enforced | Preserved strict stdio JSON-RPC framing over `StartConfined` (`proxy --profile`, `tools list --profile`, `TestConfinedMCPGateway_EndToEnd`). |
| `kernveil-audit-integrity` | Runtime Executed / Enforced | Eliminated dual-journal sequence race via single shared `Request.AuditJournal`; recorded `confined` and `sandbox_session_id` fields. |
| `kernveil-cli-engineering` | Runtime Executed / Enforced | Updated `proxy`, `tools`, `install`, `sandbox`, and `version` (`0.3.1-mission03.1`) with fail-closed `ExitUsageOrConfig` on unsupported confinement. |
| `kernveil-supply-chain` | Runtime Executed / Enforced | Integrated `pkgid` re-validation and offline-first confinement preflight inside `internal/installer`. |
| `golang-concurrency` | Runtime Executed / Enforced | Structured concurrent `stdout`/`stderr` pump lifecycle and shutdown grace escalation in `StartConfined` (`ConfinedProcess.Wait`) and `runtimeexec`. |
| `golang-context` | Runtime Executed / Enforced | Verified prompt workload teardown via `TestStartConfined_ContextCancelTerminatesPromptly`. |
| `kernveil-adversarial-testing` | Runtime Executed / Enforced | Authored Linux enforcement tests, `FuzzValidateHostContext`, `FuzzDecodeSessionRecord`, `FuzzSpecValidate`, 6 `M031-*` security mutations, and 1,000-launch endurance test. |
| `differential-review` | Runtime Executed / Enforced | Audited full Mission 03 -> 03.1 diff surface for regressions, FD leaks, home-dir bypasses, and fail-closed exits. |
| `systematic-debugging` | Runtime Executed / Enforced | Diagnosed root causes for Linux `sandbox-cov.test` `TMPDIR` ENOENT (`D-03-04` resolved), dual audit `seq=1` collision, stage-2 `EnsureTmpDir` `EACCES`, and `attestBoundary` mutation masking. |
| `test-driven-development` | Runtime Executed / Enforced | Added failing unit/Linux tests for each hardened invariant before accepting fixes (`hostcontext_test.go`, `runtimeexec_test.go`, `cli_sandbox_test.go`). |
| `verification-before-completion` | Runtime Executed / Enforced | Enforced fresh Windows `verify.ps1` + WSL2 Linux binary + mutation + CLI acceptance evidence after every source edit. |
| `kernveil-release-engineering` | Executed in CI & Tooling | Fixed `govulncheck` `GOROOT` execution (`No vulnerabilities found`), updated `.github/workflows/ci.yml` to prevent silent kernel test skips, added `scripts/dev/verify-linux.ps1`. |
| `property-based-testing` | Conceptually Applied (via Go fuzzing) | No dedicated rapid/proptest generator added beyond Go native fuzz harnesses (`Fuzz*`). |
| `kernveil-durable-storage` | Referenced | Preserved atomic temp-write + rename invariants in `internal/sandbox/session.go` and `audit.Journal`. |
| `kernveil-rollback-safety` | Deferred / Future Scope | Bounded recovery design (`Mission 04+`); not yet implemented as active code in `0.3.1`. |
| `kernveil-skill-security` | Verified via `verify.ps1` | Verified all 20 active skills and 45 hashed files against `skills.lock.json`. |
