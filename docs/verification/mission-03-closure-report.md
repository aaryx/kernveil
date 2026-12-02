# Mission 03 Closure Report

- **MISSION 03 STATUS: PARTIALLY COMPLETE**
- **CONFINEMENT STATUS: VERIFIED WITHIN DOCUMENTED LINUX PROFILE — on a WSL2 kernel only**
  (`6.6.87.2-microsoft-standard-WSL2`). Native bare-metal/distribution-kernel verification: NOT RUN.
- **SUPPLY-CHAIN STATUS: PARTIALLY ENFORCED** (unchanged from Mission 02; Mission 03 makes no new
  supply-chain claims and does not weaken existing ones).
- **MISSION 04 READINESS: CONDITIONAL GO**

## 1. Why "partially complete" rather than complete

Delivered and measured: a real kernel boundary for filesystem, process, network, secret and resource
domains on `linux/amd64`, a strict profile model, attested two-phase launcher, session records, audit
outcomes, CLI surface, and evidence for every gate that could run here.

Not delivered or not verifiable on this host:

1. **Native Linux evidence.** All kernel enforcement was measured on a WSL2 kernel. That is a real
   Linux kernel, but not a distribution kernel with its own LSM configuration. The mission requires
   native evidence for a "verified" claim, so the claim is scoped to the documented profile instead.
2. **Real package-manager mediation.** No `pip install` or `npm ci` was run inside the boundary; the
   evidenced distro ships neither runtime, and the host's npm resolves through a Windows path.
3. **MCP gateway confinement (`proxy --profile`).** Not implemented. Gateway/MCP execution paths are
   unchanged and unconfined.
4. **Scanners.** `govulncheck` is present but refuses to run ("no go.mod file" despite a module
   root); `gosec`, `golangci-lint`, `gitleaks`, `osv-scanner` are not installed (Mission 02 history:
   `gosec` will not build under Go 1.27, `v2.30.0` timed out).

## 2. Gate results

| Gate | Result | Evidence |
| --- | --- | --- |
| `gofmt` | PASS | `gofmt -l internal cmd tests` empty |
| `go build ./...` | PASS | Windows host; 4 cross-targets built |
| `go vet ./...` | PASS | no diagnostics |
| Unit tests | PASS | 28 packages `ok` |
| Integration tests | PASS | `tests/integration` ok |
| Adversarial tests | PASS | `tests/adversarial` ok |
| Race detector (full suite) | PASS | `go test -race ./...`, 28 packages ok |
| Coverage | PARTIAL | overall 68.0% (Windows measurement); `internal/sandbox` 44.7% on Windows, 45.1% on Linux with the helper test excluded; `internal/cli` 55.5% |
| Native-kernel tests | PASS (WSL2) | 25 tests, `.tools/evidence/mission03-linux-tests.log` |
| Fuzzing | PASS | 19 targets, ~5.3M executions, no crashes, `docs/verification/mission-03-fuzzing-report.md` |
| Mutation testing | PASS | 5/5 killed after closing one gap, `docs/verification/mission-03-mutation-report.md` |
| CLI acceptance | PASS | `docs/verification/mission-03-cli-acceptance.md`, transcript in `.tools/evidence/` |
| Benchmark | PASS | policy 744.5 ns/op; profile path 45.1 µs/op |
| Endurance | PASS | 100/100 launches, 64 ms each, 0 zombies/leftovers |
| Cross-builds | PASS | `linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/arm64` |
| `govulncheck` | BLOCKED | tool refuses: "no go.mod file" |
| Other scanners (`gosec`, `golangci-lint`, `gitleaks`, `osv-scanner`) | NOT RUN | not installed; no network install authorised |
| Skills verifier | PASS | 20 skills, 45 files (`D:\Project\Skills` untouched) |
| Native bare-metal Linux | NOT RUN | no such host available |

## 3. Enforcement actually measured

- Landlock ABI 3 denies reads, writes, `readdir` and exec outside grants, including on the 9p mount
  that hosts this repository.
- Six namespaces differ from the supervisor's at attestation; `CapEff=0`, `NoNewPrivs=1`,
  `Seccomp=2` are read by the supervisor from `/proc`, not taken from the child's word.
- A real Go workload calling `ptrace` receives `EPERM`; its ordinary file work succeeds.
- A host loopback listener is unreachable from inside; `/proc/net` is unreadable.
- The audit journal and session state cannot be read or written from inside.
- `RLIMIT_FSIZE` truncates at the configured ceiling; a timeout kills the workload tree with zero
  leftovers.
- Environment canaries (`KERNVEIL_TEST_CANARY`, `SSH_AUTH_SOCK`) are absent; pinned `PATH` wins.
- 100 sequential launches: 100 successes, 300 audit records, verified chain, no survivors.

## 4. Defects found and fixed during Mission 03

| ID | Defect | Impact | Fix |
| --- | --- | --- | --- |
| D-03-01 | seccomp program placed `ALLOW` after the deny return, so every syscall hit `ERRNO` | workloads died with `SIGTRAP`; filter denied everything | reordered program; verified by a real workload |
| D-03-02 | profile digest hashed non-canonical state | encode/decode changed the digest, breaking attestation | `cloneForDigest` + normalisation before hashing |
| D-03-03 | host environment could override pinned fixed variables | `PATH`/`HOME` injection into the workload | fixed values take precedence |
| D-03-04 | supervisor probed protected paths before creating the session state dir | launch failed with `ENOENT` instead of a clean denial | create state dir before probing |
| D-03-05 | launcher exec'd the symlink-resolved binary, discarding `argv[0]` | multi-call binaries broke (`/bin/sh` ran as `busybox -c`) | exec the requested path; re-resolve and compare before exec |
| D-03-06 | Landlock read-only roots were granted `TRUNCATE` | read roots could be truncated by a workload | removed `TRUNCATE` from read/exec masks |
| D-03-07 | Windows path containment used `/` and case-sensitive prefixes | `--writable` with forward slashes rejected as outside the workspace | `comparablePath`/`underAny` normalisation |
| D-03-08 | supervisor `/proc` capability cross-check had no test (mutation survived) | second independent verification was unverified | extracted `verifyStatusFields` + unit test |
| D-03-09 | profile validation could not reject the home directory without becoming identity-dependent | either a false claim or a non-deterministic rule | credential-directory names rejected in validation; home rejected in generation |

## 5. Residual limitations (documented, not hidden)

1. `allowed_executables` authorises resolved binaries; multi-call binaries authorise their applets.
   Demonstrated in acceptance (`/bin/echo` runs, an unauthorised copy is refused).
2. `/proc` is not granted by generated profiles; workloads needing `/proc/self` require an explicit
   grant that also exposes whatever that mount contains.
3. Network isolation is namespace-only; no in-boundary address/port policy.
4. No cgroup budgets; rlimits only.
5. `internal/sandbox` coverage (~45%) is the lowest in the repository: half of it is Linux-only and the
   stage-2 child is not instrumented by `-cover` (it execs, losing counters).
6. The measured host's root filesystem is 127 MB; two evidence runs were invalidated by `ENOSPC` and
   re-run. Those runs are recorded rather than deleted, because "95 failures" would otherwise look like
   a confinement defect.
7. Audit chain verification is internal consistency, not an external anchor.

## 6. Evidence index

| Artifact | Path |
| --- | --- |
| Native-kernel test log | `.tools/evidence/mission03-linux-tests.log` |
| CLI acceptance transcript | `.tools/evidence/mission03-cli-acceptance.log` |
| Endurance transcript | `.tools/evidence/mission03-endurance.log` |
| Architecture | `docs/architecture/secure-execution-runtime.md`, `sandbox-backend.md` |
| Capability research | `docs/research/linux-runtime-capabilities.md` |
| Contracts | `docs/security/sandbox-security-contract.md` + five domain contracts |
| Threat model | `docs/security/runtime-threat-model.md` |
| Verification reports | `docs/verification/mission-03-*.md` |
| Skill matrix | `docs/skills/mission-03-skill-execution-matrix.md` |
| ADR | `docs/adr/ADR-0015-secure-execution-runtime-boundary.md` |
| Mission 04 handoff | `docs/architecture/mission-04-handoff.md` |

## 7. Mission 04 readiness

**CONDITIONAL GO.** The boundary is real, measured and fails closed, which is enough to build on. The
conditions are that Mission 04 must not extend the verified claim beyond the documented profile, must
obtain native-Linux evidence before broadening platform statements, and must not describe gateway or
package-manager execution as confined while those paths remain unconfined.
