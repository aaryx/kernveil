# KERNVEIL Security Guarantees

Only guarantees backed by implemented, executed mechanisms are listed. Mission 00 rows are now
**executed on Windows AMD64** (previously `NOT RUN` at Mission 00 authoring time). Mission 01 rows
were verified in this mission.

| Guarantee | Mechanism | Mode | Verification |
| --- | --- | --- | --- |
| Unauthorized MCP tool calls are never forwarded upstream | Default-deny policy + capability firewall before dispatch | `GATEWAY` | Integration suite counts upstream calls (0 for denied); endurance run: 6000 allowed / 6000 observed, 0 unauthorized |
| Explicit deny overrides allow deterministically | Sorted evaluation, deny precedence | `GATEWAY`/CLI | Unit + property/fuzz tests (`FuzzPolicyEvaluate`, 1.59M execs) |
| Mandatory audit precedes upstream dispatch | Synchronous append + `fsync`, abort on error | `GATEWAY` | `TestMission01_MandatoryAuditFailureBlocksDispatch` (0 upstream calls); mutation M04 |
| Malformed/oversized/duplicate-key JSON-RPC fails safely | Bounded reader, strict validator, depth limit | `GATEWAY` | Protocol tests + `FuzzParseMessage` (116k execs) |
| Package metadata checks never download or execute package code | Read-only bounded HTTP GET, redirect host pinning | `package check` | Registry/supply-chain tests with fixtures |
| No runtime AI/ML dependency | stdlib-only module | all | `go.mod` single module, `go list -m all` = 1 line |
| **Tool definitions have stable, deterministic fingerprints** | Versioned canonical profile `kernveil-tool-fingerprint-v1` + SHA-256 | CLI/gateway | Determinism tests, `FuzzComputeDeterministic` (698k execs), mutation M08 |
| **Material metadata changes are detected** | Fingerprint comparison per catalog generation; drift audit | `GATEWAY` | `TestMission01_MetadataChangeInvalidatesTrust`, `TOOL_METADATA_DRIFT` evidence |
| **Trusted tools require explicit enrollment** | Persisted trust store, exact fingerprint+profile match | `GATEWAY` | `TestMission01_TrustGatingAndRevocationBlockDispatch`, mutation M06 |
| **Revoked or corrupted trust cannot authorize** | State machine + digest-protected store → `UNAVAILABLE` | `GATEWAY` | Revocation, corruption, restart tests |
| **Argument schema violations are never dispatched** | Bounded schema subset before policy | `GATEWAY` | Integration test proves 0 upstream calls; mutation M03 |
| **Unsupported capabilities are refused safely** | Explicit matrix, `-32601` | `GATEWAY` | Conformance tests; endurance 700 capability refusals, 0 upstream |
| **Server identity cannot be spoofed into authority** | Authorization bound to configured `server_id` only | `GATEWAY` | Identity separation test with contradictory `serverInfo` |
| **Denied operations leave durable evidence** | Audit record per denial with stable reason code | `GATEWAY` | 16,001-record endurance chain verified |

## Explicit non-guarantees (Mission 01)

- **No OS confinement.** No namespaces, seccomp, Landlock, cgroups, or network isolation. The
  upstream process retains the launching user's full authority. `CONFINED` remains unimplemented
  and is rejected as a configuration value.
- **No proof of upstream behaviour.** Fingerprints cover advertised metadata only. An upstream can
  execute different code with identical metadata, or change behaviour between discovery and call.
  "Trusted" means "a human approved this exact advertised definition", not "this tool is safe".
- **No executable or artifact identity.** No binary hashing, no interpreter-transitive identity,
  no signature verification.
- **No protection outside the proxy.** Agent actions that bypass `kernveil proxy` are unmediated.
- **No external audit checkpoint.** Local hash chains detect modification relative to trusted
  state but not full rewrite or tail truncation by an administrator with file access.
- **No human approval backend.** `REQUIRE_APPROVAL` still fails closed.
- **No installer interception or provenance verification** (Mission 02).
- **No remote transport.** Only stdio MCP is mediated; Streamable HTTP is not implemented, so
  clients configured for HTTP must use a stdio bridge outside KERNVEIL.
- **No Linux runtime verification.** Cross-compilation passes; native execution `NOT RUN`.
- **Diagnostic-sink backpressure is the host's responsibility.** Upstream stderr is bounded (64 KiB
  ring buffer, dedicated drain goroutine), but the gateway writes its own diagnostics synchronously
  to the provided sink; a blocking sink can stall request handling. This is documented, not solved.

## Mission 02 guarantees (mediated supply-chain path)

These hold only for inputs KERNVEIL parses and for the two mediated installer operations.

| Guarantee | Mechanism | Verification |
| --- | --- | --- |
| Only exact, ecosystem-correct identities can be authorized | `pkgid` classification; policy requires EXACT + registry source | Identity tests/fuzz; mutation M02-02 |
| Explicit deny overrides allowlisting and all signals | Evaluator order; allowlist bypasses age only | `TestDenyPrecedenceAndAllowlistCannotBypass`; mutation M02-02 |
| Missing/unavailable registry metadata cannot authorize | `VERIFICATION_REQUIRED`/classified lookup errors | `TestMetadataFreshnessAndAvailability`; mutation M02-03 |
| Required artifact digests cannot be bypassed | Verified-digest count against declared digests | `TestArtifactDigestAndProvenanceRequirements`; mutation M02-01 |
| Required provenance cannot be bypassed when unverifiable | Fail-closed provider + policy requirement | `TestArtifactDigestAndProvenanceRequirements`; mutation M02-04 |
| Modified plans cannot authorize | SHA-256 plan digest + plan ID recomputation | `TestPlanRoundTripAndIntegrity`; mutation M02-06 |
| Expired plans cannot authorize | Lifetime ≤24 h, checked at apply time | `TestPlanExpiryAndPolicyBinding`; mutation M02-05 |
| Policy changes invalidate plans | Policy digest bound and compared at apply | `TestMediatorRejectsTamperedExpiredAndPolicyMismatchedPlans` |
| Changed install input cannot be dispatched | SHA-256 of lockfile/requirements re-checked before spawn | `TestMediatorRejectsChangedInstallInput`; mutation M02-07 |
| Mandatory audit precedes installer dispatch | Two durable appends before child creation; failure denies | `TestMediatorSuccessAuditsBeforeDispatch`, `TestMediatorRequiresAuditAndVerifiedArtifacts` |
| Denied installs invoke no installer | Denial matrix counts executor calls | `TestMediatorDenialMatrixNeverDispatches`; mutation M02-08 |
| Modified/missing stored artifacts cannot be installed | Store re-verification before dispatch | `TestMediatorRequiresAuditAndVerifiedArtifacts`; mutation M02-10 |
| Unsupported dependency sources fail closed | Per-source policy evaluation | `TestDependencyGraphPolicies`; mutation M02-09 |
| SBOM never claims installed state | Plan-only export with `RESOLVED_NOT_INSTALLED` | `TestFromPlanProducesScopedCycloneDX` |

### Explicit non-guarantees (Mission 02)

- **No OS confinement, no universal interception, no process/network isolation.**
- **No real package-manager execution verified**; the mediated path is validated with injected
  executors and subprocess authorization tests.
- **No Sigstore/SLSA verification**; the default provenance provider is unsupported and fails closed.
- **No proof of package safety** from digests, provenance, age, popularity or absence of advisories.
- **No protection against same-user rewriting of store, plan, policy or journal.**
- **No complete dependency closure** beyond what the supported lockfile parser establishes.
- **No MCP install mediation.**

## Mission 04 guarantees (identity, scoped capability, human approval & replay prevention)

| Guarantee | Mechanism | Verification |
| --- | --- | --- |
| Public trust manifest never exposes private Ed25519 seeds | `keyring.json` stores public metadata only; private seeds live in `keys/*.key.json` (`0600`) | `TestStore_InitSignVerifyRestartAndNoPrivateKeyLeak`, `TestCLI_IdentityCapabilityApprovalSessionAndVersion` |
| Rotated keys cannot verify new credentials; revoked keys fail closed | Status state machine in `keyring.Store` (`ACTIVE`, `ROTATED`, `REVOKED`) + `revocations.json` | `TestStore_RotationRevocationAndCorruptionFailClosed`, `TestKeyringCoverageAndEdgeCases` |
| Cross-domain / cross-session / policy-changed / arg-mutated replay fails closed | Ed25519ctx context strings + supervisor-recomputed `ActionDigest` + `VerifyExpectation` | `TestCapability_IssueVerifyScopeDomainsAndPropertyInvariants`, mutations M3–M5 |
| Single-use grants cannot be consumed more than once concurrently or across processes | OS-atomic `O_CREATE\|O_EXCL` claim tombstones (`claims/*.claim`) | `TestApprovalGoroutineContentionOnceOnly` (`32` goroutines), `TestClaimSingleUseCrossProcessOnceOnly` (`10` OS processes), mutation M7 |
| Requestor cannot approve its own `REQUIRE_APPROVAL` action | Explicit `approver != principal` check in `approval.Store.Approve` | `TestApprovalLifecycleApproveClaimAndOutcome`, `TestCLI_IdentityCapabilityApprovalSessionAndVersion`, mutation M6 |
| Clock rollback >5s fails closed instead of resurrecting expired grants | Monotonic `clock-floor.json` persisted in `identity` and `approval` stores | `TestApprovalQueueFloodDenyRevokeExpiryAndClockRollback`, mutation M8 |
| Hard policy `DENY`, drifted metadata, bad artifact digests cannot be approved away | Strict gate ordering (`DENY` & technical integrity checks run prior to approvals) | `TestGateway_ApprovalLifecycleReplayTamperRevokeAndDeny`, `TestInstaller_RequireApprovalSingleUseAndTechnicalGatesNeverBypassed`, mutation M1 |
| Confined children cannot read or tamper with keyring or approval stores | `HostContext.WithAuthStores` enforced in `ValidateHostContext`, `runtimeexec`, `installer`, `cli` | `TestValidateHostContext_ManualAndGeneratedProfiles`, `TestLinuxConfinedChildCannotReadKeyringOrApprovalCanaries`, mutation M10 |

### Explicit non-guarantees (Mission 04)

- **Capabilities are signed bearer tokens, not hardware proof-of-possession.** A host process sharing the supervisor's UID outside `CONFINED` mode that steals a signed credential before consumption can present it before expiry or revocation.
- **Software-key custody only (no HSM/TPM sealing).** Private seeds live in owner-only local JSON files; compromised host user accounts can read local seeds.
- **No external interactive approval UI or multi-party quorum.** Approvals use local durable CLI / programmatic requests (`kernveil approval approve`).

## Mission 05 & 06 guarantees (forensics, recovery, confinement closure & hardening)

| Guarantee | Mechanism | Verification |
| --- | --- | --- |
| Confined runtime closes arbitrary inherited host FDs prior to workload `exec` | `markInheritedFDsCloseOnExec` flags all FDs `>= 6` (`FD_CLOEXEC`) cleanly preserving Go runtime netpoll until atomic kernel `syscall.Exec` teardown | `verify-linux.ps1` (`TestLaunchEstablishesAttestedBoundary`, `TestStartConfined_InteractiveStdioAndStderrBackpressure`) |
| `io_uring` and modern mount APIs blocked in `CONFINED` seccomp policy | `seccomp_linux.go` denylist adds `io_uring_setup/enter/register` & `open_tree/move_mount/fsopen/fsconfig/fsmount/fspick/mount_setattr` | `verify-linux.ps1` (`sandbox.test`, `TestSeccompDeniesDocumentedSyscallInWorkload`) |
| Aggregate memory, PIDs, and CPU enforced across confined process trees | Ephemeral `kernveil-<sessionID>` cgroups v2 subtree + `cgroup.kill` + fail-closed `ReasonDeniedPlatform` when missing/unwritable | `TestLinuxCgroupV2AggregateLimitsAndFailClosed` (`/bin/sh: can't fork: Resource temporarily unavailable`) |
| Stale MCP tool catalogs fail closed after upstream change notification | `catalog.Store.MarkStale()` + gateway `CATALOG_STALE` enforcement until refreshed by `tools/list` | `TestGateway_ToolsListChangedInvalidatesCatalogFailClosed` (`MUT-01` killed) |
| Registry, artifact & OSV HTTP clients reject private/loopback/link-local/CGNAT IPs | `internal/netguard` dial-time IP validation (`SafeDialContext`) & TLS 1.2 + cross-origin redirect lock | `go test -race ./internal/netguard ./internal/registry ./internal/artifact ./internal/vuln` |
| Installer subprocesses enforce strict offline resolution (`--offline`, `--no-index`) | Fixed-argv `npm ci --offline` & `pip install --no-index --require-hashes` + `os.Lstat` symlink-swap refusal | `TestRealPipInstall_VerifiedOfflineWheel` (`pip 26.2.1`), `TestRealNPMInstall_OfflineAndIgnoreScripts` (`npm 11.11.0`), `MUT-05` |
| Deterministic typosquatting & confusable signals never override hard policy | `internal/typosquat` Damerau-Levenshtein + confusable detection wired monotonically into `supplypolicy` | `go test -race ./internal/typosquat ./internal/supplychain ./internal/supplypolicy`, `FuzzEvaluate` |
| SLSA v1.x & PEP 740 bundles reject subject mismatches & unrooted Sigstore payloads fail closed | Canonical `Statement` / bundle unwrapping, fail-closed `StatusUnsupported` on missing trusted Fulcio/CTFE roots | `go test -race ./internal/provenance`, `FuzzVerifyBundle`, `MUT-07` |
| Cross-journal spliced audit lines rejected even with valid self-hashes | Explicit `rec.PrevHash != expectedPrev` verification in `audit.ValidateRecord` | `TestAudit_ChainSpliceWithValidSelfHashRejected` (`MUT-03` killed) |

