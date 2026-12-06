# Independent Security Review Guide — KERNVEIL (`v0.8.0-rc.2` / `Mission 09` Hardened Branch)

**Status:** Published Pre-Release Candidate `v0.8.0-rc.2` + Mission 09 hardening (`feature/mission-09-production-qualification`, **no external third-party audit completed yet**).  
**Module:** `github.com/aaryx/kernveil`  
**Go Toolchain:** `1.27.4` (`go.mod` `go 1.27.0`, `CGO_ENABLED=0`)

---

## 1. Purpose of This Package

This directory indexes everything an independent security auditor, cryptographic reviewer, or platform maintainer needs to evaluate KERNVEIL's trust boundaries, threat model, kernel confinement implementation, rooted Sigstore verification, persistence durability, and known limitations without marketing inflation.

---

## 2. Architecture & Trust Boundaries

1. **Unified Runtime Entry Points (`internal/cli`, `internal/runtimeexec`):**
   - `GATEWAY` (portable stdio MCP proxy; policy, schema validation, tool trust fingerprinting, durable audit, single-use capabilities).
   - `CONFINED` (`linux/amd64` only; fails closed elsewhere via `sandbox.CheckSupported()`): 6 Linux namespaces (`user`, `pid`, `mnt`, `net`, `ipc`, `uts`), Landlock LSM (ABI >= 3), `PR_SET_NO_NEW_PRIVS`, `CapEff == 0`, seccomp-BPF denylist, rlimits, FD close >= 6, ambient env scrubbing, `HostContext` store isolation (audit, state, keyring, approval, snapshot, recovery, trust-root stores), and optional cgroups v2 budgets.
   - Authoritative threat models:
     - [docs/security/threat-model.md](../threat-model.md)
     - [docs/security/runtime-trust-boundaries.md](../runtime-trust-boundaries.md)
     - [docs/security/runtime-limitations.md](../runtime-limitations.md)
     - [docs/security/security-invariant-registry.md](../security-invariant-registry.md)

2. **Supply-Chain & Rooted Sigstore Provenance (`internal/provenance`, `internal/netguard`, `internal/registry`, `internal/artifact`, `internal/installer`):**
   - Pinned `TrustRootStore` (`internal/provenance/trustroot.go`, [provenance-root-trust-contract.md](../provenance-root-trust-contract.md)) verifying Fulcio certificates, SCTs, Rekor transparency logs, OIDC issuer/SAN/source-repo/workflow claims, and SLSA v1 / PEP 740 subject digests via `sigstore-go@v1.4.1` ([ADR-0023](../../adr/ADR-0023-rooted-sigstore-verification.md)).
   - SSRF / DNS-rebinding firewall (`internal/netguard/netguard.go`) using `net/netip` special-purpose prefix blocking (`0.0.0.0/8`, RFC1918, `169.254.0.0/16`, CGNAT, NAT64, Teredo, 6to4, `::/96`), dial-time IP pinning, `Proxy: nil`, `TLS >= 1.2`, and cross-origin redirect refusal.

3. **Cryptographic Authorization, Tamper-Evident Audit & Bounded Recovery (`internal/keyring`, `internal/capabilitytoken`, `internal/approval`, `internal/audit`, `internal/checkpoint`, `internal/snapshot`, `internal/recovery`, `internal/safefs`):**
   - RFC 8032 `Ed25519ctx` key-purpose separation (`capability`, `audit_checkpoint`, `evidence`), cross-process file locking (`flock`/`LockFileEx`), `O_CREATE|O_EXCL` single-use claim tombstones, SHA-256 hash-chained JSONL journals, and `os.OpenRoot`-bounded workspace recovery.

---

## 3. Auditor Reproduction Commands

Run on Windows (`powershell`) or Linux (`bash` + WSL2):

```bash
# 1. Verify workspace & skill integrity
pwsh -NoProfile -File scripts/skills/verify.ps1

# 2. Verify dependency integrity, compiled SBOMs, and vulnerabilities
go mod verify
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 -quiet -exclude=G101,G103,G204,G304,G401,G505 ./cmd/... ./internal/...
# See dependency-assurance.md + sbom/kernveil-compiled-deps.{cdx,spdx}.json
# and ../../verification/mission-08.1-fuzzing-report.md for gosec unexcluded rule triage (0 G104 issues)

# 3. Run portable test suite with race detector
go test -race -count=1 ./...

# 4. Linux-only mandatory kernel confinement suite (requires Landlock ABI>=3, seccomp, unprivileged userns)
go test -v -count=1 ./internal/sandbox ./internal/runtimeexec ./internal/installer ./internal/approval ./tests/integration
```

For Windows developers using the workspace toolchain wrapper:
```powershell
powershell -NoProfile -File scripts\dev\verify.ps1
powershell -NoProfile -File scripts\dev\verify-linux.ps1
```

---

## 4. Prioritized Reviewer Questions, Critical Focus Areas & Defect Status

Auditors should specifically challenge these priority questions:
1. **Stage-1 → Stage-2 Handshake (`internal/sandbox/handshake_linux.go`, `stage2_linux.go`):** Can symlink re-resolution, handshake deadline expiry, or `/proc/<pid>` inspection race with `syscall.Exec` or leave orphaned namespaces? Look at `ConfinedProcess.WaitDone()` / `Shutdown()` serialization and stage-2 handshake deadlines (`D-081-06`).
2. **Rooted Sigstore Verification & Updater Custody (`internal/provenance/sigstore.go`, `trustroot.go`, `bundles.go`):** Validate `InitRootWithUpdater` + `UpdateRootSigned` (`Ed25519ctx`), atomic `RevokeRoot` commit ordering (`D-081-03`), anti-rollback checks, and fail-closed PEP 740 verification without outer fallback (`D-081-02`).
3. **Supply-Chain Mediation & SSRF Firewall (`internal/supplypolicy`, `internal/installer`, `internal/netguard`):** Verify `EvaluatePlanMeta` completeness against tamper/missing digests/provenance (`D-081-01`), `SafeDialContextWithResolver` pre-DNS zone rejection, and IANA 2024–2026 IPv6 prefixes (`D-081-09`).
4. **Recovery Atomicity & Store Isolation (`internal/recovery`, `internal/snapshot`, `internal/sandbox/hostcontext.go`):** Confirm `RECOVERY_APPROVED` pre-dispatch audit fails closed into `OUTCOME_UNKNOWN` before mutating files (`D-081-07`) and `.kernveil-*` / `.kernveil-trustroots` exclusion (`D-081-05`, `D-081-08`).

### Sanitized Artifact, Findings & Assurance Index
- **Dependency & Compiled SBOM Package:** [dependency-assurance.md](dependency-assurance.md), [kernveil-compiled-deps.cdx.json](sbom/kernveil-compiled-deps.cdx.json), [kernveil-compiled-deps.spdx.json](sbom/kernveil-compiled-deps.spdx.json).
- **OpenSSF Scorecard & Governance Assessment:** [openssf-scorecard-assessment.md](openssf-scorecard-assessment.md).
- **Sanitized Defect Register & Mission 08.1 / 09 Closure:** `D-081-01`..`D-081-10` and `D-09-01`..`D-09-05` all closed and verified ([defect-register.md](../../verification/defect-register.md), [mission-09-adversarial-review.md](../../verification/mission-09-adversarial-review.md)).
- **External Review Tracking & Outreach Drafts (Pending):** [findings-register.md](findings-register.md) (`PENDING EXTERNAL AUDIT`), [outreach-templates.md](outreach-templates.md) (`NOT SENT — DRAFT ONLY`).
- **Assurance Evidence:** Inspect [mission-09-baseline.md](../../verification/mission-09-baseline.md), [mission-09-platform-matrix.md](../../verification/mission-09-platform-matrix.md), [mission-09-arm64-qualification.md](../../verification/mission-09-arm64-qualification.md), [mission-09-supply-chain-assurance.md](../../verification/mission-09-supply-chain-assurance.md), and Mission 09 verification reports in `docs/verification/`.
- **Non-Claims & Explicit Limitations:**
  - Windows, macOS, and `linux/arm64` have **no** kernel confinement implementation (`CONFINED` fails closed).
  - Local Linux verification runs under WSL2 (`6.6.87.2-microsoft-standard-WSL2`) and GitHub `ubuntu-latest`; bare-metal distro kernels (`SELinux`/`AppArmor` interactions) and native Apple Silicon hardware are not locally verified (`NOT RUN`).
  - Streamable HTTP MCP transport ([ADR-0024](../../adr/ADR-0024-streamable-http-deferral-and-m08-contract.md)) and hardware HSM/TPM key sealing remain deferred.
