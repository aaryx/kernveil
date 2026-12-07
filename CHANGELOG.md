# Changelog

## `v0.8.0-rc.3` — Mission 09 / 09.1 / 09.2 (Security Hardening, CLI UX, Compatibility & Release Qualification)

### Security, CLI & Build Hygiene Fixes
- **`defaultTmpDir` Symlink Containment Fix (`internal/sandbox/builtin.go`)**: Applied `resolvePathEvaluatingExisting` inside `defaultTmpDir` so symlinked `opts.TmpSubdir` overrides resolve relative to evaluated `WriteRoots[0]` and fail closed on out-of-workspace escapes (variant of `D-09-05`, verified TDD RED->GREEN on WSL2 and targeted mutation `M092-MUT-01`).
- **Consistent Subcommand `--help` / `-h` / `help` UX (`internal/cli/`)**: Added shared `isHelpToken`, `handleGroupArgs`, and `parseFlagSet` helpers across all CLI command groups, subgroups, and leaf commands so help requests exit `0` cleanly to `stdout` without disturbing `ExitUsageOrConfig` (`2`) on empty or invalid flag calls (`TestMission091_CLIHelpHierarchyAndErrorSemantics`).
- **Release Metadata & Windows Formatting Parity (`buildinfo`, `kernveil-release`, `install.*`, `.gitattributes`)**: Updated default pre-release references to `v0.8.0-rc.3` and enforced `*.go text eol=lf` alongside `*.sh text eol=lf` so fresh clones pass `gofmt -l` cleanly regardless of local `core.autocrlf`.
- **Portable POSIX Demo & Linux Platform Qualification Kit (`examples/demo/demo.sh`, `scripts/dev/platform-qualification/`)**: Converted `demo.sh` to portable POSIX `sh` with `KERNVEIL_BIN`/`MOCKMCP_BIN` support and explicit missing-Go diagnostics; added `qualify-linux.sh` collecting sanitized kernel/LSM/cgroup telemetry and running 6 real `CONFINED` probes (`overall_status: PASS` on WSL2).
- **Client Fixture Validator & Governance Hardening (`tests/integration/client_compat_m091_test.go`, `.github/`)**: Validated all 5 shipped client templates (`claude-desktop.json`, `cursor-mcp.json`, `gemini-cli.json`, `antigravity-mcp.json`, `codex-config.toml`) against live `kernveil proxy` <-> `mockmcp` (`-race`) and `codex mcp list --json`; added `.github/CODEOWNERS` and `persist-credentials: false` across all CI/release checkouts (`actionlint v1.7.12` clean).

### Verification Reconciliation & Handoff
- Reconciled `80` raw historical mutation records into `77` deduplicated canonical mutants (`77/77` killed on `8230af0`) plus `11/11` affected & newly added security mutants (`M092-MUT-01`, `M092-MUT-02`, `mission031`, sandbox invariants) killed on PR #4; verified `35` Win / `44` Linux unexcluded `gosec` findings + `17` `#nosec` annotations (`0` CI gate issues, `0` `govulncheck` hits); ran `85.1%` Windows coverage (`-race`), `verify-linux.ps1`, `36/36` fuzz targets, benchmarks, endurance suites, and created [docs/security/external-review/reproduction-guide.md](docs/security/external-review/reproduction-guide.md), [docs/verification/mission-09.2-closure-report.md](docs/verification/mission-09.2-closure-report.md), and [docs/verification/mission-10-handoff.md](docs/verification/mission-10-handoff.md).

### Included Earlier (`main` `8230af0` — Mission 09 PR #3)

### Security & Defect Closure (`D-09-01` .. `D-09-05`)
- **Schema Required-Property Coercion Closure (`internal/gateway` — `D-09-01`)**: Fixed `validateArguments` so omitted (`{}`) and explicit `"null"` tool arguments re-check `missing required property` constraints even when a tool schema omits `"type":"object"`, eliminating an upstream dispatch bypass.
- **Interrupted Approved Claim Lifecycle & Audit Attribution (`internal/gateway` — `D-09-02`)**: Updated `failIncompleteRequests` so in-flight `tools/call` operations carrying a `ClaimReceipt` transition their approval record from `CLAIMED` to `OUTCOME_UNKNOWN` and emit `ApprovalID`/`CapabilityID`/`KeyID`/`ActionDigest` on `INTERRUPTED_SESSION` audit records.
- **Bounded Catalog Pagination Lifecycle & Store Copy Hardening (`internal/gateway`, `internal/provenance` — `D-09-03`, `D-09-04`)**: Threaded session `ctx` and `bgWG.Wait()` into paginated `refreshCatalog` shutdown cleanup, and synchronized `TrustRootStore` access with `mu sync.RWMutex` and defensive slice copying in `Document()`.
- **Confined Symlinked Workspace Normalization (`internal/sandbox` — `D-09-05`)**: Updated `NewStrictOffline` to resolve `opts.Writable` via `resolvePathEvaluatingExisting` against the `EvalSymlinks`-canonicalized workspace before validation and fail-closed escape refusal.

### Assurance, Compatibility & Pilot Readiness
- **Verification & Hardening Matrix**: Executed `36/36` fuzz targets (`7,047,279` execs, `0` crashes), `50/50` security mutants (`45` historical + `5` Mission 09), `85.15%` Windows / `82.55%` WSL2 statement coverage, `0` findings on `govulncheck`/`gosec`/`actionlint`, `28/28` microbenchmarks, `1M` policy / `100k` audit / `10k` gateway / `500` WSL2 confined endurance, live stdio MCP proxy conformance tests, ARM64 syscall pre-port analysis, opt-in `examples/pilot/` evaluation kit, `openssf-scorecard-assessment.md`, `findings-register.md`, and aligned doc/installer default release references to published `v0.8.0-rc.2`.

## `v0.8.0-rc.2` — Mission 08.1 (Final Engineering Closure, Governance & Qualified Pre-Release)

### Security & Defect Closure (`D-081-01` .. `D-081-10`)
- **Mandatory Plan-Policy & PEP 740 Fail-Closed Enforcement (`D-081-01`, `D-081-02`)**: Added `Engine.EvaluatePlanMeta` enforced in both `installer.Mediator.Apply` and `kernveil install apply`, and removed the insecure PEP 740 unsigned outer-repository fallback in `internal/provenance`.
- **Authenticated `TrustRootStore` Updates & Atomic Revocation (`D-081-03`)**: Added `InitRootWithUpdater` / `--updater-pub` requiring verified `Ed25519ctx` signatures for `UpdateRootSigned` transitions; fixed `RevokeRoot` to persist atomically before updating in-memory active state.
- **Confinement, Wait-Channel & Recovery Audit Hardening (`D-081-05` .. `D-081-08`)**: Excluded `.kernveil-*` metadata directories and `.kernveil-trustroots` from `snapshot` & `recovery` targets (`HostContext`), added `WaitDone()` / `Shutdown()` serialization on `ConfinedProcess`, bounded Linux stage-2 handshake deadlines, and enforced pre-dispatch `RECOVERY_APPROVED` audit commit before mutating files in `internal/recovery`.
- **SSRF IPv6 Prefix & Installer Script Hardening (`D-081-04`, `D-081-09`, `D-081-10`)**: Blocked RFC 9637 / RFC 9602 / RFC 4843 / RFC 7343 IPv6 ranges and pre-DNS zone literals (`SafeDialContextWithResolver`), aligned `install.sh` / `install.ps1` default version to `v0.8.0-rc.1` with strict archive/tag validation, parameterized `release.yml` (`rehearsal`/`draft`), mapped `APPROVAL_*` install denials to `ExitPolicyDenied`, and updated `kernveil-release --version` default to `v0.8.0-rc.1`.

### Assurance, Governance & DevEx
- **Coverage, Mutation, Fuzzing & Endurance Closure**: Lifted Windows `amd64` cross-package coverage to `85.01%` (`11,840/13,928` statements), verified `75/75` security mutants (`45/45` across updated historical scripts + `30/30` markdown/M08.1 invariants), executed `9,863,636` fuzz runs across all `36` fuzz targets (`0` failures), tightened CI `gosec` by removing `G104` from `-exclude`, verified compiled CycloneDX/SPDX dependency SBOMs (`68` external modules, `0` ML/LLM deps), ran `1M`-eval endurance + `1,000` WSL2 confined launches, and added [docs/user-guides/pilot-guide.md](docs/user-guides/pilot-guide.md).

## `v0.8.0-rc.1` — Mission 08 (Final Security Assurance, Runtime Provenance & Pre-Release Readiness)

### Security & Fixes (`D-08-01` .. `D-08-06`)
- **Rooted Runtime Sigstore Verification & Trust-Root Lifecycle (`internal/provenance`, `internal/cli`, `ADR-0023`)**: Added `TrustRootStore` (`provenance root <init|update|revoke|retire|status>`, `safefs` locking, anti-rollback version/timestamp checks, symlink refusal) and `SigstoreProvider` (`github.com/sigstore/sigstore-go@v1.4.1`) verifying Fulcio certificates, SCTs, Rekor inclusion proofs, OIDC issuer/SAN/source-repo/workflow bindings, and SLSA/PEP 740 subject digests offline without TOFU downloads.
- **Secure-by-Default Cross-Platform Installers (`scripts/install/install.sh`, `install.ps1`)**: Enforced `cosign verify-blob` or `gh attestation verify --signer-workflow aaryx/kernveil/.github/workflows/release.yml --deny-self-hosted-runners` by default prior to atomic install; isolated unsafe bypass flags exclusively to local `--local-dir` / `-LocalDir` dev testing.
- **SSRF & Proxy Bypass Remediation (`internal/netguard`, `D-08-01`)**: Upgraded `ValidateIP` to `net/netip` with IPv4-in-IPv6 unmapping (`::/96` + `Unmap()`), zone refusal, and full IANA special-purpose/transition prefix blocking (`0.0.0.0/8`, NAT64, Teredo, 6to4, discard, benchmarking, reserved/broadcast); pinned `Proxy: nil` on `NewHTTPTransport`.
- **HostContext Trust-Root Isolation (`internal/sandbox/hostcontext.go`, `D-08-02`)**: Added `TrustRootDir` / `WithTrustRootStore` protecting provenance trust roots against confined child read/write overlap.
- **Subprocess Wait Channel Race Fix (`internal/execution`, `internal/sandbox/handshake_linux.go`, `D-08-03`, `D-08-04`)**: Separated broadcast `exited chan struct{}` from `waitDone chan error` so context watchers, `Result()`, and `Shutdown()` never steal non-zero child exit codes.
- **Release & CI Hardening (`.github/workflows/ci.yml`, `release.yml`, `D-08-05`)**: Upgraded `govulncheck` to `v1.10.0` (symbol scan on Go `1.27.4`), included `dist/*.sbom.*.json` in `attest-build-provenance`, aligned workflow action SHAs (`checkout@v7.0.1`, `setup-go@v7.1.0`), and added `FuzzVerifySigstoreRooted` + `FuzzValidateIP` to CI fuzz smoke checks.

### Added (Adoption, Review & Assurance Infrastructure)
- **Runnable Offline Demo & Reviewer Package (`examples/demo/`, `docs/security/external-review/README.md`, `standards-control-mapping.md`, `ADR-0024`)**: Self-contained `demo.ps1`/`demo.sh` scripts, independent security audit reproduction guide, OWASP LLM / SLSA / NIST SSDF mapping, honest residual risk register, and post-Mission 08 roadmap.

## `v0.7.0-rc.1` — Mission 07 (Reproducible Builds, Signed Releases & Installation Infrastructure)

### Changed & Aligned
- **Module Identity Alignment (`ADR-0021`, `go.mod`)**: Aligned Go module path and imports from `github.com/kernveil/kernveil` to `github.com/aaryx/kernveil` (`0` external Go runtime modules preserved; cryptographic domain separation prefixes unchanged).

### Added
- **Link-Time Version & Provenance Metadata (`internal/buildinfo`, `internal/cli`)**: Deterministic `version`, `commit`, `channel`, `build_status`, `module_path`, and optional explicit `build_timestamp` (`SOURCE_DATE_EPOCH`) exposed via `kernveil version --json` and `kernveil doctor --json`, plus fixed `doctor` plain-text `CONFINED mode` status reporting on Linux.
- **Deterministic Pure-Go Release Builder (`internal/release`, `cmd/kernveil-release`, `ADR-0022`)**: Cross-platform `CGO_ENABLED=0 -trimpath -ldflags="-s -w -buildid="` compilation and stdlib deterministic `.tar.gz`/`.zip` archive packaging (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`), archive member path-traversal/symlink verification, strict `SHA256SUMS` generation/verification, and `FuzzParseChecksums`/`FuzzParseVersion`.
- **Fail-Closed Cross-Platform Installers & User Guides (`scripts/install/`, `docs/user-guides/`)**: User-local `install.sh` (POSIX) and `install.ps1` (Windows) enforcing HTTPS transport, pre-extract `SHA256SUMS` & path validation, optional Cosign/GitHub Build Provenance signature enforcement (`--require-signature`), and state-preserving upgrades/uninstalls (`~/.kernveil` untouched).
- **CI Release Workflow (`.github/workflows/release.yml`)**: SHA-pinned least-privilege release workflow verifying dual-build byte-for-byte reproducibility, generating CycloneDX/SPDX SBOMs (`syft`), keyless Sigstore Cosign bundles (`cosign sign-blob`), GitHub SLSA Build Provenance (`actions/attest-build-provenance`), and gated GitHub pre-releases.

## Unreleased — Mission 06 (`0.6.0-mission06`, Security Assurance, Capability Closure & Release Candidate Hardening)

### Fixed (Defect Closure `D-06-01` .. `D-06-06` & Netpoll/Cgroup Race Fix)
- **Gateway Stale Catalog Fail-Closed (`internal/catalog`, `internal/gateway` — `D-06-01`)**: `notifications/tools/list_changed` immediately marks the active catalog snapshot stale (`Snapshot.Stale`); `GATEWAY` and `CONFINED` modes deny tool execution fail-closed (`CATALOG_STALE`) until refreshed by `tools/list`.
- **Installer Offline Isolation & Symlink-Swap Guard (`internal/installer` — `D-06-02`)**: Replaced `--prefer-offline` with strict `--offline` on `npm ci`, added `--no-index` on `pip install`, enforced `os.Lstat` + `EvalSymlinks` checks on install inputs, added `SpecOptions` cache paths and `WithRecoveryStores` confinement integration.
- **SSRF & DNS-Rebinding Guard (`internal/netguard`, `registry`, `artifact`, `vuln` — `D-06-03`)**: Pure-Go `SafeDialContext` and cross-origin `CheckRedirect` lockdown blocking loopback, RFC1918, `169.254.0.0/16`, `100.64.0.0/10` CGNAT, and multicast endpoints with TLS 1.2+ enforcement.
- **Extended Sandbox Env Injection Blocklist (`internal/sandbox/profile.go`, `internal/execution` — `D-06-04`)**: Blocked `ZDOTDIR`, `IFS`, `PROMPT_COMMAND`, `CDPATH`, `PYTHONUSERBASE`, `PYTHONINSPECT`, `PYTHONBREAKPOINT`, `PYTHONWARNINGS`, `NODE_EXTRA_CA_CERTS`, `PIP_*`, `NPM_CONFIG_*`, `HOSTALIASES`, and `WSLENV`.
- **Seccomp `io_uring` & Modern Mount API Denylist (`internal/sandbox/seccomp_linux.go` — `D-06-05`)**: Added `io_uring_setup/enter/register` and `open_tree`/`move_mount`/`fsopen`/`fsconfig`/`fsmount`/`fspick`/`mount_setattr` to `deniedSyscallsV1`.
- **Inherited FD Cleanup & Pre-Spawn Cgroups Validation (`internal/sandbox/stage2_linux.go`, `handshake_linux.go` — `D-06-06`)**: Switched stage-2 FD cleanup to `markInheritedFDsCloseOnExec` (`FD_CLOEXEC` for all FDs `>= 6`, preventing Go runtime `epollwait` crashes while closing host descriptors atomically at `syscall.Exec`), moved cgroup creation before `cmd.Start()`, and eliminated `| tee` exit-code masking in `scripts/dev/verify-linux.ps1`.
- **Approval Queue Scalability & Cross-Journal Splice Test (`internal/approval/approval.go`, `internal/audit/audit_m06_test.go`)**: Fixed O(N^2) filesystem rescanning in `approval.Open`/pending queue accounting and added `TestAudit_ChainSpliceWithValidSelfHashRejected` (identified via `MUT-03`).

### Added (Capability Closure & Assurance)
- **Offline Installer Staging & Real `pip`/`npm` Tests (`internal/installer/staging.go`, `internal/cli/supply.go`)**: `StagePipWheelhouse`, `StageNPMOfflineCache`, CLI flags `--wheelhouse`/`--pip-target`/`--npm-cache`, plus real `pip 26.2.1` and `npm 11.11.0` (`--ignore-scripts`) tests.
- **Deterministic Zero-ML Typosquatting (`internal/typosquat`, `internal/supplychain`, `internal/supplypolicy`)**: Damerau-Levenshtein, delimiter, scoped-shadow, visual-confusable, and combosquat detection with `DenyHighTyposquat` monotonic policy toggle.
- **SLSA v1.x & PEP 740 Provenance (`internal/provenance/bundles.go`)**: Added `workflow.repository`, `AllowedSourceRepos`, PEP 740/Sigstore bundle unwrapping with fail-closed `StatusUnsupported` on missing trusted roots.
- **Linux Cgroups v2 Aggregate Budgets (`internal/sandbox/cgroup_linux.go`)**: Ephemeral `kernveil-<sessionID>` controller enforcement (`memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`, `cgroup.kill`) with fail-closed `ReasonDeniedPlatform`.
- **Client Compatibility & CI Hardening (`examples/clients/`, `docs/adr/ADR-0020-streamable-http-feasibility.md`, `.github/workflows/ci.yml`)**: Client configuration templates (Claude Desktop, Codex, Gemini CLI, Cursor, Antigravity), Streamable HTTP ADR, Version `0.6.0-mission06`, CI gates for `gosec v2.30.0`, `actionlint v1.7.12`, `govulncheck v1.1.4`, `gitleaks`, `FuzzVerifyBundle`/`FuzzEvaluate`, and native Ubuntu real `pip3`/`npm`/cgroup kernel enforcement.

## Unreleased — Mission 05 (`0.5.0-mission05`, Tamper-Evident Checkpoints, Forensics & Bounded Recovery)

### Added
- **Shared Crash-Durability & Locking (`internal/safefs`)**: Exclusive cross-process file locking (`flock`/`LockFileEx`), atomic temp+sync+rename+POSIX parent-dir `fsync`, exclusive `O_CREATE|O_EXCL` claim writes, fault-injection hooks (`BeforeSync`, `BeforeRename`), and strict duplicate-key/trailing-token JSON decode.
- **Key-Purpose Separation, Audit v4, Rotation & Checkpoints (`internal/keyring`, `internal/audit`, `internal/checkpoint`)**: Added isolated `PurposeCapability`, `PurposeCheckpoint`, and `PurposeEvidence` key roles (`ErrKeyPurposeMismatch`); Schema v4 audit records (`ledger_id`, `snapshot_id`, `recovery_plan_id`) retaining full v1–v3 verification; exclusive `OpenJournal` writer lock (`ErrJournalLocked`); segment archive rotation preserving SHA-256 continuity; bounded forensic `SearchRecords`; and Ed25519ctx checkpoints (`kernveil-checkpoint-v1`) detecting truncation, ledger replacement, and divergent history.
- **Incident Reconstruction & Offline Evidence Bundles (`internal/incident`, `internal/evidence`)**: Correlated forensic reconstruction separating `ObservedEvents`, `DerivedConclusions`, and `UnknownGaps`; secret-scrubbed Ed25519ctx evidence bundles (`COMPLETE_JOURNAL`, `VERIFIED_PREFIX`, `SELECTED_EVENTS`, `PARTIAL_RECONSTRUCTION`) verified offline via `os.Root` against explicit pinned public keys.
- **Bounded `os.Root` Snapshots & Approval-Bound Recovery (`internal/snapshot`, `internal/recovery`, `internal/runtimeexec`, `internal/sandbox`)**: Enrolled workspace validation, content-addressed SHA-256 blob storage, `os.OpenRoot` traversal refusing symlinks/FIFOs/sockets/devices/reparse points, pre/post-exec snapshot integration in `runtimeexec`, `HostContext.WithRecoveryStores` confinement protection, immutable `DomainRecovery` plans, non-destructive conflict-aware preview/apply, durable recovery journaling (`PLANNED->APPLYING->RECOVERED_VERIFIED`), and explicit irreversibility documentation.
- **CLI & Verification Gates (`internal/cli`, `scripts/dev/`)**: Added `audit checkpoint|search|rotate`, `incident inspect|timeline`, `evidence export|inspect|verify`, `snapshot create|list|inspect|verify|diff`, `recovery plan|inspect|preview|request-approval|apply|verify`, `identity --purpose`, Version `0.5.0-mission05`, 3 new fuzz targets (`1,773,041` combined fuzz executions), 100-cycle endurance test, snapshot/audit benchmarks, Linux FIFO/symlink/cross-process lock tests in `verify-linux.ps1`, and `11/11` `mission05-mutation-tests.ps1`.

### Fixed
- **Approval Claim & Clock-Floor Hardening (`internal/approval`, `internal/identity`)**: Unified `ClaimSingleUse` under one store lock (closing concurrent `RevokeTarget` TOCTOU and Step 3 write error drops), added corrupt tombstone detection (`InspectClaim`), serialized `approval.Open` startup checks under store lock (`ERROR_SHARING_VIOLATION` under 10-process Windows load), propagated `RecoveryPlanID`/`RecoveryPlanDigest` in `CreateRequest`, and scanned existing records when `clock-floor.json` is absent.

## Unreleased — Mission 04 (`0.4.0-mission04`, Identity, Scoped Capabilities & Human Approval)

### Added
- **Cryptographic Identity & Keyring (`internal/keyring`, `internal/identity`)**: Ed25519ctx key lifecycle (`init`, `rotate`, `revoke`, `register-key`), strict separation of public `keyring.json` from owner-only private seeds (`keys/<key_id>.key.json`), domain-bound cryptographic sessions (`kvs-*` across `mcp_tool_call`, `installer_apply`, `confined_exec`, `admin_approval`), and persistent 5s monotonic `clock-floor.json` rollback guard.
- **Scoped Capabilities & Canonical Action Binding (`internal/capabilitytoken`)**: Versioned `Ed25519ctx`-signed credentials (`"kernveil-cap-v1:" + domain`, `max_uses`, max TTL 24h) bound to salted canonical `ActionDigest`, rejecting cross-domain, cross-session, wrong-audience, policy-changed, expired, key-revoked, and argument-tampered calls (`subtle.ConstantTimeCompare`).
- **Human Approval Workflow & OS-Atomic Replay Prevention (`internal/approval`)**: Durable `PENDING` requests with bounded queue (`DefaultMaxPending = 256`), arg scrubbing prior to disk write, redacted `Store.Get`/`List`, non-self-approval (`ErrSelfApproval`), 5-target revocation ledger (`approval`, `capability`, `session`, `key`, `fingerprint`), `OUTCOME_UNKNOWN` non-replayability, and OS-atomic `O_CREATE|O_EXCL` claim tombstones (`32`-goroutine race & `10`-process OS contention verified).
- **Unified Authorization Service (`internal/authorization`)**: Shared orchestrator powering `gateway` (strips `_meta.kernveil` prior to upstream RPCs, `-32003` structured denial data), `installer` (approval never bypasses tampered inputs, bad digests, expired plans, or missing confinement), and `runtimeexec` (`HostContext.WithAuthStores` protecting `IdentityDir` & `ApprovalDir` under Linux confinement).
- **Policy `REQUIRE_APPROVAL` & Audit Schema v3 (`internal/policy`, `internal/audit`)**: Deterministic `REQUIRE_APPROVAL` (`ApprovalRequired` / `Approval*` reason codes) strictly subordinate to hard `DENY` finality; Schema v3 hash-chained records binding `key_id`, `capability_id`, `approval_id`, `action_digest` with expanded secret redaction and v1/v2 backward compatibility.
- **CLI Integration & CI (`internal/cli/authz.go`, `.github/workflows/ci.yml`)**: `kernveil identity`, `kernveil capability`, `kernveil approval`, `kernveil session create|revoke`, `--identity-dir` / `--approval-dir` / `--approval-id` / `--require-approval` flags on `proxy`, `install apply`, `run`, `sandbox validate`, and Version `0.4.0-mission04`.

## Unreleased — Mission 03.1 & GIT-01 (`0.3.1-mission03.1`, Initial Public Publication)

### Security & Privacy Disclosure
- Prepared repository for initial public publication on `https://github.com/aaryx/kernveil` under Apache-2.0 with separate upstream notices preserved in `THIRD_PARTY_NOTICES.md`.
- Added `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/`, `.github/dependabot.yml`, expanded `.gitignore` runtime exclusions, and machine-independent repository-relative documentation links.

### Added
- **Unified execution runtime (`internal/runtimeexec`)**: single supervised process abstraction supporting `ModeUnconfined` (`internal/execution`) and `ModeConfined` (`internal/sandbox.StartConfined`), with explicit `Spec.Validate`, structured shutdown (`Wait` / grace escalation), and zero silent downgrades.
- **Streaming confined execution (`sandbox.StartConfined`)**: non-blocking stdin/stdout pipes + 64 KiB concurrent stderr `tailBuffer` with full two-phase boundary attestation before returning to callers.
- **Trusted host identity & protected directory separation (`internal/sandbox/hostcontext.go`)**: `ResolveHostContext` (`os/user`) and `ValidateHostContext` reject manual/generated profiles touching `HomeDir` or overlapping `AuditDir`/`StateDir`/`PolicyDirs`/`TrustDirs`/`ArtifactDirs` writes (keeping read-only `ArtifactDirs` allowed for offline installers).
- **Confined MCP & Installer CLI flags**: `kernveil proxy --profile`, `kernveil tools list|inspect --profile`, and `kernveil install apply --profile`; extended `kernveil sandbox validate` with `--audit`, `--state-dir`, and `--structural-only`. Version bumped to `0.3.1-mission03.1`.
- **Verification & CI infrastructure**: `.artifacts` Linux coverage (`55.5%` `sandbox-cov.test` with 0 excluded tests + `GOCOVERDIR` CLI profiling), `scripts/dev/verify-linux.ps1`, `scripts/dev/mission031-mutation-tests.ps1` (`6/6` killed), 1,000-launch WSL2 endurance test, `BenchmarkConfinedLaunch`, `testdata/confinedmcp` + `TestConfinedMCPGateway_EndToEnd`, and updated `.github/workflows/ci.yml` failing loudly if mandatory kernel tests skip.

### Fixed
- **Full path segment & protected path hardening (`profile.go`)**: `rejectsSensitiveRoot` checks every path segment and `/root`, blocks wholesale `/proc` and `/sys` reads/writes, blocks `write_files` inside `exec_roots`, and uses `pathsOverlap` consistently.
- **Two-phase attestation isolation (`handshake_linux.go`, `stage2_linux.go`)**: added supervisor-assigned `SessionID` echo and `verifyBoundaryEvidence` validation before `/proc` inspection (`M031-01`), plus explicit `CloseOnExec` across FDs `3..5`.
- **Single shared `*audit.Journal` (`sandbox.Request.AuditJournal`)**: eliminated dual-handle `seq=1` audit collisions between `sandbox` and `gateway` (`D-031-04`).
- **WSL2 rootfs & `-cover` compatibility**: fixed `EnsureTmpDir` UID `65534` ownership (`euid == 0`), `NewStrictOffline` workspace `exec_roots`, POSIX protected-dir normalization on Windows, and `-cover` helper `TMPDIR`/`GOCOVERDIR` isolation (`D-03-04`).
- **`govulncheck` local toolchain invocation (`scripts/dev/verify.ps1`)**: fixed missing `GOROOT` pointing to `.tools\go` (`No vulnerabilities found.`).

### Documented
- Architecture, contracts, threat boundaries, and Mission 03.1 reports (`ADR-0016`, `unified-execution-runtime.md`, `profile-validation-contract.md`, `executable-authorization-contract.md`, `runtime-trust-boundaries.md`, `runtime-limitations.md`, and `docs/verification/mission-03.1-*`).
- Honest `NOT RUN` records preserved for bare-metal distribution Linux kernel, real upstream `pip`/`npm` execution (absent in `docker-desktop` WSL2), and uninstalled optional scanners (`gosec`, `golangci-lint`, `gitleaks`, `osv-scanner`, `semgrep`).

## Unreleased — Mission 03 (Secure Execution Runtime)

### Added
- **Confined execution** (`internal/sandbox`): real kernel boundary on `linux/amd64` — Landlock LSM
  (ABI ≥ 3) for filesystem, six namespaces (user, pid, mount, network, ipc, uts), credential drop,
  `no_new_privs`, seccomp-BPF denylist v1 and rlimits. No external module; `syscall` and `/proc` only.
- **Strict profile model** (`profile.go`, `builtin.go`): schema version 1, duplicate/unknown key
  rejection, thirteen mandatory controls, canonical digest, environment allowlist with pinned values,
  credential-directory and `/` root rejection, builtin `strict-offline` generator.
- **Two-phase attested launcher** (`launcher_linux.go`, `handshake_linux.go`, `stage2_linux.go`):
  stage 2 applies controls and self-probes; the supervisor independently verifies `/proc` status,
  namespace inodes and the profile digest, then sends a single ACK byte before `exec`.
- **Session records** (`session.go`): per-launch evidence (boundary, exit code, leftovers, kernel
  release), ownership checks, `session list|inspect|stop`.
- **Audit outcomes**: `sandbox_authorized`, `sandbox_dispatched`, `sandbox_exited`, `sandbox_failed`,
  `sandbox_denied` in the existing hash-chained journal.
- **CLI**: `sandbox doctor|validate|explain|init`, `run`, `session list|inspect|stop`; version
  `0.3.0-mission03`. Unsupported platforms exit `2` with an explicit missing-control list — no silent
  downgrade.
- **Verification**: 25 native-kernel tests, 19 fuzz targets (`FuzzProfileDecode` is new), 5/5 mutation
  kills, 100-launch endurance run, benchmarked profile path, scripted CLI acceptance with real exit
  codes.

### Fixed
- seccomp program layout that denied every syscall (workloads died with `SIGTRAP`).
- Profile digest instability across encode/decode, which broke attestation comparison.
- Host environment overriding policy-pinned variables such as `PATH`/`HOME`.
- Launcher executing the symlink-resolved binary, which broke multi-call binaries (`/bin/sh`).
- Landlock `TRUNCATE` over-grant on read-only and exec roots.
- Windows path containment that rejected forward-slash writable roots.
- Supervisor state directory created after the denial probes (first launch failed with `ENOENT`).
- Supervisor `/proc` capability cross-check had no test; mutation testing exposed it and a unit test
  now covers it.

### Documented
- `allowed_executables` authorises resolved binaries, so multi-call binaries authorise their applets
  (NOT ENFORCED); `/proc` is not granted by generated profiles; network isolation is namespace-only
  (no in-boundary policy); no cgroup budgets.
- All kernel evidence is from a WSL2 kernel; native Linux and real `pip`/`npm` mediation are NOT RUN.

## Unreleased — Mission 02 (Software Supply-Chain Firewall)

### Added
- **Package identity** (`internal/pkgid`): PEP 503 / npm-specific normalization, exact-version
  classification, explicit registry binding, purl; unsupported constraints/sources classified.
- **Artifact integrity** (`internal/artifact`): SHA-256/512 and SRI parsing, streaming verification,
  strongest-algorithm result, content-addressed store with re-verification, host-restricted HTTPS
  fetcher.
- **Dependency graphs** (`internal/depgraph`): npm lock v1/v2/v3 and hash-pinned requirements,
  explicit closure/pinned-set semantics, cycle/duplicate/oversize/depth handling.
- **Advisories** (`internal/vuln`): OSV provider, stated-severity-only policy, withdrawn handling.
- **Provenance** (`internal/provenance`): fail-closed provider interface, `UnsupportedProvider`
  default, local Ed25519 DSSE/in-toto profile with subject-digest binding.
- **Supply-chain policy** (`internal/supplypolicy`): strict schema, deny precedence, separate age
  rules, digest/provenance/vulnerability/source/closure/script/freshness requirements.
- **Immutable plans** (`internal/installplan`): digest/plan ID, ≤24 h lifetime, policy and input
  binding, strict `Decode`, `ValidateStrict`.
- **Installer mediation** (`internal/installer`): `npm ci` and hash-pinned wheel-only `pip install`,
  fixed argv/no shell, pre-dispatch + dispatch + completion audit, denial matrix.
- **Metadata cache** (`internal/cache`): TTL/stale/hard expiry, entry integrity, corruption state,
  eviction, concurrent access.
- **SBOM** (`internal/sbom`): CycloneDX 1.5 from verified plans with `RESOLVED_NOT_INSTALLED` scope.
- **CLI**: `package inspect|verify|explain`, `dependency scan|graph`, `artifact verify|store`,
  `provenance verify`, `install plan|verify|apply`, `sbom export`, `cache status|verify`; version
  `0.2.0-mission02`.
- Mission 02 audit outcomes for package lookup/denial, artifact verification, plan creation.
- 9 new fuzz targets (2,482,831 executions), a Mission 02 mutation harness (10/10 detected), policy
  latency/endurance tests, and benchmarks for policy, hashing, plan digest and lock parsing.
- Contracts, threat model, research, evidence reports, closure report and Mission 03 handoff.

### Fixed
- PyPI version-specific artifact probe no longer fails metadata retrieval when the endpoint is
  unavailable; the gap is recorded and never authorizes.
- Added strict bounded installation-plan decoding.

### Known limitations
- No Sigstore/SLSA verification; provenance default is unsupported.
- No MCP install mediation; installer boundary is the mediated invocation only.
- Real `npm`/`pip` execution not verified; coverage 78.5% overall.

## Unreleased — Mission 01 (MCP Tool Integrity, Trust and Granular Authorization)

### Added
- **Tool catalog** (`internal/catalog`): immutable generationed snapshots, bounded size, duplicate
  rejection, all-or-nothing publish, retained previous generation on failure.
- **Versioned tool fingerprints** (`internal/fingerprint`): `kernveil-tool-fingerprint-v1`, SHA-256
  over a canonical profile that binds configured server identity, description, input/output
  schemas, annotations, unknown members, and presence flags. Documented as narrower than RFC 8785.
- **Persistent tool trust** (`internal/tooltrust`): `UNKNOWN`/`DISCOVERED`/`TRUSTED`/`CHANGED`/
  `REVOKED`/`UNAVAILABLE`, digest-protected atomic document, in-session reload for out-of-band
  revocation, corruption fails closed.
- **Argument schema validation** (`internal/schema`): bounded JSON Schema subset with work budget;
  unsupported keywords refuse the schema instead of being ignored.
- **Capability firewall** (`internal/capability`): explicit direction-aware matrix; unsupported
  methods fail with `-32601`; capability negotiation never grants authority.
- **Authorization record** in the gateway binding session, request id, server, tool, fingerprint,
  catalog generation, policy version, and decision reason.
- **CLI**: `tools list|inspect|fingerprint`, `trust list|enroll|revoke`, `policy simulate`
  (simulation results are explicitly marked and cannot authorize dispatch).
- **Audit schema v2**: fingerprint, catalog generation, trust state, discovery/trust/capability/
  schema evidence; v1 records still verify; pure `DecodeRecord` for high-throughput fuzzing.
- **Separate package age and version age** semantics in the supply-chain gatekeeper, with distinct
  reason codes (`PACKAGE_TOO_RECENT`, `VERSION_TOO_RECENT`, `METADATA_INCOMPLETE`).
- Benchmarks for parsing, fingerprinting, schema validation, policy, catalog lookup, trust lookup,
  durable audit append, and end-to-end mediation; a per-request latency-percentile test.
- Opt-in 10,000-operation endurance workload and a mutation-testing harness
  (`scripts/dev/mission01-mutation-tests.ps1`).
- Documentation: server identity contract, tool trust state machine, argument validation contract,
  protocol conformance, tool integrity/persistence/policy evidence, fuzzing/mutation/performance/
  endurance reports, client compatibility guides, ADR-0008..0010.

### Changed
- `tools/call` now resolves an authoritative catalog entry and denies removed tools
  (`TOOL_NOT_IN_CATALOG`) instead of falling back to stale session state.
- Trust-dependent policy requires exact fingerprint **and** profile version equality.
- Session drift is cleared only by explicit re-enrollment of the current fingerprint.
- DENY rules using `denied_keys`, `denied_substrings`, or `allowed_keys_only` are rejected at
  configuration validation (inverted semantics); positive matchers remain supported.
- Strict JSON trailing-data detection now rejects any non-EOF second decode result.

### Fixed
- CLI discovery response id correlation (all `tools list`/`inspect` runs previously timed out).
- Trust-invalidation audit evidence was never emitted on metadata change.
- Re-enrollment could not restore authority while a session drift mark persisted.
- Removed tools remained dispatchable from stale session state.
- Inverted DENY-rule constraints could silently deny unrelated calls.
- Trailing bytes after a JSON value could be accepted instead of rejected.

Full list with severity and evidence: `docs/verification/defect-register.md`.

## Mission 00.1
- Toolchain bootstrap, compilation recovery, race-tested verification, adversarial hardening,
  fuzz campaign, six mutation checks, 1,000-call endurance, live CLI acceptance. See
  `docs/verification/mission-00.1-closure-report.md`.

## Mission 00
- Foundation: strict config, deterministic policy, stdio MCP gateway, hash-chained audit,
  PyPI/npm metadata gatekeeper, CLI, tests, CI workflow.
