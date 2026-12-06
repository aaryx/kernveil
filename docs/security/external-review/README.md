# Independent Security Review Guide — KERNVEIL

**Current Qualification Baseline:** `main` (`8230af0` + Mission 09.1 closure PR) / Published Pre-Release [`v0.8.0-rc.2`](https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.2)  
**External Audit Status:** **`PENDING EXTERNAL AUDIT`** (Internal AI-assisted reviews and self-authored tests are explicitly *not* independent third-party audits.)  
**Module:** `github.com/aaryx/kernveil` | **Go Toolchain:** `1.27.4` (`go.mod` `go 1.27.0`, `CGO_ENABLED=0`)

---

## 1. Purpose & Trust Posture

This package indexes everything an independent Linux systems researcher, Go security auditor, cryptography reviewer, MCP implementer, or engineering pilot evaluator needs to inspect KERNVEIL's security guarantees, threat models, reproduction steps, and unresolved boundaries.

- **Source Review vs. Binary Review:** Source-level static/dynamic review inspects commits on `main` (and Mission 09.1 closure PR). Binary/provenance review verifies signed artifacts on GitHub Releases (`v0.8.0-rc.2` today; `v0.8.0-rc.3` / `v1.0.0` only after explicit authorization and tag signing).

---

## 2. Core Trust Boundaries & Design Documents

1. **MCP Protocol Firewall & Runtime Execution (`internal/gateway`, `internal/runtimeexec`, `internal/cli`):**
   - `GATEWAY` (portable stdio-only MCP mediation per [ADR-0024](../../adr/ADR-0024-streamable-http-deferral-and-m08-contract.md)): default-deny policy, exact JSON-RPC ID preservation, bounded JSON Schema validation (`D-09-01`), tool trust fingerprinting, `CATALOG_STALE` drift invalidation, durable audit, and fail-closed `OUTCOME_UNKNOWN` approval handling (`D-09-02`).
   - `CONFINED` (`linux/amd64` only; fails closed elsewhere via `sandbox.CheckSupported()`): 6 Linux namespaces (`user`, `pid`, `mnt`, `net`, `ipc`, `uts`), Landlock LSM (ABI >= 3), `PR_SET_NO_NEW_PRIVS`, `CapEff == 0`, `seccomp-BPF` (`AUDIT_ARCH_X86_64`), rlimits, FD close >= 6, env scrubbing, evaluated `defaultTmpDir` containment (`TmpSubdir` symlink fix), `HostContext` store isolation, and optional cgroup v2 budgets.
   - Authoritative threat models: [threat-model.md](../threat-model.md), [runtime-trust-boundaries.md](../runtime-trust-boundaries.md), [security-invariant-registry.md](../security-invariant-registry.md).

2. **Supply-Chain Gatekeeper & Rooted Sigstore Provenance (`internal/provenance`, `internal/netguard`, `internal/installer`, `internal/supplypolicy`):**
   - Offline `TrustRootStore` (`sigstore-go@v1.4.1`, [ADR-0023](../../adr/ADR-0023-rooted-sigstore-verification.md)) validating Fulcio certs, SCTs, Rekor proofs, OIDC claims, and SLSA/PEP 740 subject digests with `Ed25519ctx` signed root rotation.
   - SSRF & DNS-rebinding firewall (`internal/netguard/netguard.go`) using `net/netip` special-purpose blocking, dial-time IP pinning, `Proxy: nil`, `TLS >= 1.2`, and cross-origin redirect refusal.

3. **Cryptography, Audit Integrity & Bounded Recovery (`internal/keyring`, `internal/audit`, `internal/checkpoint`, `internal/snapshot`, `internal/recovery`):**
   - RFC 8032 `Ed25519ctx` purpose separation, cross-process `flock`/`LockFileEx` journal locks, `O_CREATE|O_EXCL` claim tombstones, SHA-256 hash-chained JSONL journals, and `os.OpenRoot`-bounded workspace recovery.

---

## 3. Auditor Index & Supporting Evidence

| Document | Scope |
|---|---|
| [reproduction-guide.md](reproduction-guide.md) | 5–10 min auditor smoke suite, full qualification commands, and `v0.8.0-rc.2` release reproduction |
| [findings-register.md](findings-register.md) | Live external audit findings register (**currently empty — `PENDING EXTERNAL AUDIT`**) |
| [outreach-templates.md](outreach-templates.md) | Draft engagement packages for 5 reviewer audiences (**`NOT SENT — DRAFT ONLY`**) |
| [mission-09.1-openssf-assessment.md](mission-09.1-openssf-assessment.md) | OpenSSF Scorecard & maintainer governance posture (`CODEOWNERS`, `persist-credentials: false`, trade-offs) |
| [dependency-assurance.md](dependency-assurance.md) & `sbom/` | Compiled external module inventory (`68` modules, `0` copyleft, `0` runtime ML/LLM) |
| [mission-09.1-mutation-reconciliation.md](../../verification/mission-09.1-mutation-reconciliation.md) | Deduplicated `77 / 77` unique historical + M09 security mutants killed on `main` |
| [mission-09.1-scanner-assurance.md](../../verification/mission-09.1-scanner-assurance.md) | Reproducible `govulncheck`, `gosec` (unexcluded rule triage + `#nosec` audit), `actionlint`, `gitleaks` |
| [mission-09.1-native-platform-handoff.md](../../verification/mission-09.1-native-platform-handoff.md) | Reproducible [qualify-linux.sh](../../../scripts/dev/platform-qualification/qualify-linux.sh) harness + bare-metal Linux / ARM64 / macOS matrix |
| [mission-09-client-matrix.md](../../compatibility/mission-09-client-matrix.md) | MCP protocol conformance & client fixture/proxy matrix |
| [../../examples/pilot/README.md](../../../examples/pilot/README.md) | Controlled zero-telemetry engineering pilot runbook |

---

## 4. Prioritized Challenge Questions for Independent Reviewers

1. **Stage-1 → Stage-2 Linux Confinement & `defaultTmpDir`:** Can symlink races across `WorkDir` / `TmpSubdir`, handshake deadline expiry, or `/proc/<pid>` inspection defeat Landlock/seccomp/mount isolation (`internal/sandbox/{builtin,handshake_linux,stage2_linux}.go`)?
2. **Sigstore Updater Custody & PEP 740:** Can compromised bundle metadata or key-rotation sequencing bypass `TrustRootStore` (`InitRootWithUpdater`, `UpdateRootSigned`, atomic `RevokeRoot`) or `Artifact.Rank()` digest selection (`internal/provenance/`, `internal/artifact/`)?
3. **Supply-Chain Plan Enforcement & SSRF Bypass:** Can crafted lockfiles, canonical name aliases, DNS-rebinding tricks, or non-canonical IPv6 transitions bypass `EvaluatePlanMeta` or `SafeDialContextWithResolver` (`internal/supplypolicy/`, `internal/netguard/`)?
4. **Recovery Atomicity & Approval Invalidation:** Can partial file faults, crash timing, or concurrent edits defeat `RECOVERY_APPROVED` pre-dispatch audit commitments or `CLAIMED` -> `OUTCOME_UNKNOWN` cleanup (`internal/recovery/`, `internal/gateway/`)?

## 5. Honest Non-Claims

- No independent third-party security audit or penetration test has been completed (`0 / 8` on Mission 09.1 external-assurance gate).
- Windows, macOS, and `linux/arm64` have no native OS sandbox enforcement backend (`CONFINED` fails closed).
- Local Linux confinement tests ran on WSL2 (`6.6.87.2-microsoft-standard-WSL2`) and GitHub Actions `ubuntu-latest`; bare-metal AppArmor/SELinux distro kernels, macOS, and ARM64 hardware remain **`NOT TESTED`**.
- Streamable HTTP MCP transport ([ADR-0024](../../adr/ADR-0024-streamable-http-deferral-and-m08-contract.md)) and HSM/TPM private-key sealing remain out of scope.
