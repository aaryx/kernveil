# KERNVEIL Post-Mission 08 Roadmap (`v0.9.0` → `v1.0.0`)

## Target Milestones Beyond `v0.8.0-rc.1`

### `v0.9.0` — Platform Expansion & Transport Hardening
1. **`linux/arm64` Kernel Confinement Parity:** Architecture-specific seccomp-BPF syscall table (`__NR_*` arm64 verification), CI arm64 self-hosted/native runner probes, and Landlock ABI checks.
2. **Bare-Metal Linux Distro Validation:** Automated testing on Ubuntu LTS, Debian, and Fedora VMs including SELinux/AppArmor interaction verification.
3. **Hardened Streamable HTTP MCP Transport (`ADR-0024` prerequisites):** Loopback/UDS bind by default, strict `Origin` validation, Ed25519 session bearer binding, `netguard` upstream SSRF enforcement, and SSE framing bounds.

### `v1.0.0` — Production GA & Ecosystem Publishing
1. **Independent Third-Party Security Audit:** External cryptographic & kernel confinement review targeting [docs/security/external-review/README.md](../security/external-review/README.md) and public remediation disclosure.
2. **Repository Governance Hardening:** Enable GitHub branch rulesets requiring signed commits, status checks (`KERNVEIL CI`), and PR reviews on `main`.
3. **Hardware Key Sealing (Optional):** PKCS#11 / TPM 2.0 signer integration for enterprise host deployments while preserving software Ed25519ctx fallback.
4. **Verified Package Distribution:** Publish signed Homebrew tap formula, Debian `.deb` / RPM packages, and Winget manifest referencing GitHub SLSA L3 + Cosign release artifacts.
