# Mission 10 Handoff — External Audit Execution, Native Multi-Platform Kernel Qualification & `v1.0.0` Gate Closure

**Predecessor Baseline:** Mission 09 (`feature/mission-09-production-qualification` PR against `main`, building on `v0.8.0-rc.2`).  
**Constraint Continuation:** Maintain zero runtime ML/LLM/embeddings/vector-DB dependencies, default-deny fail-closed authorization, stdio-only MCP mediation (unless an explicit ADR + CSRF/origin threat model authorizes Streamable HTTP), and intact `D:\Project\Skills` / `skills.lock.json`.

---

## 1. Priority Scope for Mission 10

1. **Independent External Security Audit Execution (`RR-08-03` — GA Blocker):**
   - Share [docs/security/external-review/README.md](../security/external-review/README.md) with independent cryptographic and Linux systems reviewers upon explicit maintainer authorization.
   - Triage every reported finding inside [findings-register.md](../security/external-review/findings-register.md), write failing reproduction regressions first, remediate cleanly, and verify with `-race`, fuzz, and mutation kills.
2. **Native `linux/arm64` Kernel Confinement Backend (`RR-08-01`):**
   - Implement `internal/sandbox/seccomp_linux_arm64.go` using audited `zsysnum_linux_arm64.go` numbers (removing x86-only `SYS_IOPL`/`SYS_IOPERM`/`SYS_USERFAULTFD`/`SYS_KEXEC_FILE_LOAD` gaps safely), enable `sandbox.CheckSupported()` for `linux/arm64`, and validate on real ARM64 Linux hardware or ARM64 CI runners (`AUDIT_ARCH_AARCH64` BPF verification).
3. **Bare-Metal Linux Distro & Non-WSL2 Hardware Matrix:**
   - Execute full `verify-linux` kernel confinement suites on native bare-metal Ubuntu (AppArmor unprivileged `userns` sysctl profile interactions), Fedora (SELinux), and Debian hosts; verify real host `pip`/`npm` confinement there without busybox skips.
   - Address `kernveil` stage-2 child coverage visibility optionally via `GOCOVERDIR` aggregation.
4. **OpenSSF Best Practices & Multi-Maintainer Quorum:**
   - Enable `ossf/scorecard-action` in CI, register OpenSSF Best Practices badge, set explicit `persist-credentials: false` on workflow checkouts, and configure `required_approving_review_count >= 1` once a co-maintainer is onboarded.
5. **CLI & Pilot DX Polish (Low Priority):**
   - Route `kernveil <group> --help` (e.g., `sandbox --help`, `provenance --help`, `install --help`) cleanly to subcommand-group usage summaries, and capture opt-in real-user feedback from `examples/pilot/`.

---

## 2. Explicit Non-Claims Inherited Without Change

- `linux/arm64`, `darwin/*`, `windows/amd64` `CONFINED` isolation, and bare-metal SELinux/AppArmor distros remain **NOT TESTED** / fail-closed until actually executed in Mission 10.
- Do not mint `v1.0.0` without explicit maintainer sign-off and closure of all Mission 10 blockers.
