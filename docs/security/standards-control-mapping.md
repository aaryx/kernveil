# Security Standards & Control Mapping (`v0.8.0-rc.2` / Mission 09)

This mapping documents how KERNVEIL controls align with external security frameworks. **Implemented**, **Partial**, and **Not Implemented** statuses are distinguished strictly based on verified code in this repository.

---

## 1. OWASP Top 10 for LLM / Agentic Applications & MCP Risks

| Risk Area | KERNVEIL Control | Package(s) / Mechanism | Status |
|---|---|---|---|
| **Tool Poisoning / Rug-Pull Metadata Drift** | Canonical tool fingerprinting (`kernveil-tool-fingerprint-v1`) + explicit persistent human trust (`tooltrust`) + automatic catalog invalidation on `tools/list_changed` | `internal/fingerprint`, `internal/tooltrust`, `internal/catalog`, `internal/gateway` | **Implemented** |
| **Excessive Agency / Unbounded Tool Execution** | Default-deny policy engine (`DENY > REQUIRE_APPROVAL > ALLOW`), bounded JSON Schema validation, scoped short-lived Ed25519ctx capability tokens, single-use `O_CREATE\|O_EXCL` human approval claims | `internal/policy`, `internal/schema`, `internal/capabilitytoken`, `internal/approval`, `internal/authorization` | **Implemented** |
| **Prompt Injection Leading to Shell / Env Escape** | Shell-free `execve` argv execution + blocked loader/interpreter env vars (`LD_*`, `PYTHON*`, `NODE_OPTIONS`, `PIP_*`, `NPM_CONFIG_*`, `ZDOTDIR`, `IFS`) + Linux namespace/Landlock/seccomp confinement + normalized omitted/null MCP argument schema validation (`D-09-01`) | `internal/execution`, `internal/sandbox`, `internal/runtimeexec`, `internal/gateway` | **Implemented (`linux/amd64` confined; portable `GATEWAY` env scrub)** |
| **SSRF / Internal Metadata Exfiltration** | Dial-time `net/netip` IP validation blocking RFC1918, `0.0.0.0/8`, `169.254.0.0/16`, CGNAT, NAT64, Teredo, 6to4, `::/96`; `Proxy: nil`; TLS >= 1.2; cross-origin redirect block | `internal/netguard`, `internal/registry`, `internal/artifact`, `internal/vuln` | **Implemented** |
| **Untrusted Package Hallucination / Typosquatting** | Deterministic PEP 503/npm identity normalization, zero fallback for private namespaces, metadata age gates, non-ML typosquat scoring, strict `--offline`/`--no-index`/`--ignore-scripts` installs | `internal/pkgid`, `internal/typosquat`, `internal/supplypolicy`, `internal/installer` | **Implemented** |
| **Repudiation / Post-Hoc Log Tampering** | Sequential SHA-256 hash-chained JSONL journal (`fsync` before dispatch), recursive secret redaction before hashing, cross-process locks, Ed25519ctx checkpoints, offline-verifiable evidence bundles | `internal/audit`, `internal/checkpoint`, `internal/evidence`, `internal/safefs` | **Implemented** |
| **Remote Streamable HTTP MCP Threats** | Explicitly not exposed (`stdio`-only gateway) | `ADR-0020`, `ADR-0024` | **Deferred (`v0.9.0+`)** |

---

## 2. SLSA (`v1.0`–`v1.2`) & Supply-Chain Integrity

| Requirement | KERNVEIL Implementation | Status |
|---|---|---|
| **SLSA Build L3 Provenance Generation** | GitHub Actions `release.yml` generates SLSA Build L3 provenance (`actions/attest-build-provenance`) across release archives, `SHA256SUMS`, and CycloneDX SBOMs (`dist/*.sbom.*.json`) | **Implemented (CI pipeline + `SHA256SUMS` Cosign OIDC)** |
| **Rooted Cryptographic Provenance Verification** | `SigstoreProvider` + `TrustRootStore` (`sigstore-go@v1.4.1`) verifying Fulcio certificates, SCTs, Rekor inclusion proofs, OIDC issuer/SAN/workflow bindings, and subject SHA-256 against pinned trust roots (no TOFU auto-download) | **Implemented** |
| **Immutable Installation Plans & SBOMs** | Time-bounded SHA-256 digest-bound `InstallPlan` + CycloneDX 1.5 JSON (`RESOLVED_NOT_INSTALLED` honest scope label) | **Implemented** |
| **Artifact Digest & Store Integrity** | Streaming strongest-digest (`SHA-512 > SHA-256`) verification + CAS store + symlink-swap `os.Lstat` refusal before installer spawn | **Implemented** |

---

## 3. NIST SSDF (SP 800-218) Highlights

| Practice | Mapping in KERNVEIL | Status |
|---|---|---|
| **PO.1 / PO.3 Tooling & Build Integrity** | Workspace toolchain pinning (`go 1.27.4`), deterministic `-trimpath -buildid=`, `SOURCE_DATE_EPOCH` archives (`internal/release`), pinned GitHub Action SHAs validated by `actionlint` | **Implemented** |
| **PS.1–PS.3 Protect Software / Secrets** | Owner-only key storage (`0600`/`0700`), private seed redaction (`keyring.privateKeyFile`), recursive audit redaction, CI `gitleaks` scan, zero runtime telemetry | **Implemented (Software keys; HSM/TPM deferred)** |
| **PW.7–PW.8 Code Review, Static Analysis, Testing** | Differential code reviews (`defect-register.md`), `-race` suite, native Go fuzzing targets (`go test -fuzz`), `gosec`, `govulncheck v1.10.0`, mutation verification | **Implemented** |
| **RV.1–RV.2 Vulnerability & Incident Response** | Published `SECURITY.md` disclosure policy, deterministic timeline reconstruction (`internal/incident`), conflict-checked `os.Root` snapshot recovery (`internal/snapshot`, `internal/recovery`) | **Implemented** |
