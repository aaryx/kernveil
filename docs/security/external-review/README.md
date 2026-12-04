# Independent Security Review Guide — KERNVEIL (`v0.8.0-rc.1`)

**Status:** Pre-Release Candidate (`v0.8.0-rc.1`) — No external third-party audit has been completed yet.  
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

# 2. Verify dependency integrity and vulnerabilities
go mod verify
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 -quiet -exclude=G101,G103,G104,G204,G304,G401,G505 ./cmd/... ./internal/...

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

## 4. Critical Review Focus Areas & Known Scope Limits

Auditors should specifically challenge:
- **Stage-1 → Stage-2 Handshake (`internal/sandbox/handshake_linux.go`, `stage2_linux.go`):** TOCTOU between resolved executable validation, namespace probe checks, and `syscall.Exec`.
- **Rooted Sigstore Verification (`internal/provenance/sigstore.go`, `trustroot.go`):** TUF root rotation anti-rollback invariants, Rekor timestamp consistency, and PEP 740 / SLSA DSSE payload subject binding.
- **Process Lifecycle & IPC Synchronization (`internal/execution/execution.go`, `internal/gateway/gateway.go`):** Context cancellation, pipe teardown ordering, and bounded ring/tail buffers.
- **Non-Claims & Explicit Limitations:**
  - Windows, macOS, and `linux/arm64` have **no** kernel confinement implementation (`CONFINED` fails closed).
  - Local Linux verification runs under WSL2 (`6.6.87.2-microsoft-standard-WSL2`) and GitHub `ubuntu-latest`; bare-metal distro kernels (`SELinux`/`AppArmor` interactions) are not locally verified.
  - Streamable HTTP MCP transport (`ADR-0024`) and hardware HSM/TPM key sealing are deferred.
