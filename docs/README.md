# KERNVEIL Documentation Index

Documentation for architecture decisions, security contracts, threat models, user guides, verification evidence, and client compatibility across KERNVEIL (`v0.7.0-rc.1`).

## User & Distribution Guides

- [Quick Start](user-guides/quick-start.md) & [Installation Guide](user-guides/installation.md)
- [Release Verification Guide (`cosign` / `gh attestation` / `SHA256SUMS`)](user-guides/verify-release.md)
- [MCP Client Integration Guide](user-guides/mcp-clients.md)
- [Upgrades, State Continuity & Recovery](user-guides/upgrade-and-recovery.md)

## Architecture & Decisions

- [System Overview](architecture/overview.md) & [Component Boundaries](architecture/component-boundaries.md)
- [Data Flow](architecture/data-flow.md)
- [Unified Execution Runtime (`runtimeexec`)](architecture/unified-execution-runtime.md) & [Release Architecture](architecture/release-architecture.md)
- [Identity and Authorization Architecture](architecture/identity-and-authorization.md)
- [Cryptographic Identity](architecture/cryptographic-identity-contract.md), [Capability Authorization](architecture/capability-authorization-contract.md), [Approval State Machine](architecture/approval-state-machine.md), [Replay Prevention](architecture/replay-prevention-contract.md), [Key Management](architecture/key-management-contract.md), and [Revocation Contracts](architecture/revocation-contract.md)
- [Secure Execution Runtime (`sandbox`)](architecture/secure-execution-runtime.md) & [Sandbox Backend](architecture/sandbox-backend.md)
- [Supply-Chain Firewall](architecture/supply-chain-firewall.md)
- [ADR Index (ADR-0001 to ADR-0022)](adr/README.md)
- [Mission 04 Handoff](architecture/mission-04-handoff.md) & [Mission 05 Handoff](architecture/mission-05-handoff.md)

## Security Models & Contracts

- [Security Invariants](security/security-invariants.md) & [Security Guarantees](security/security-guarantees.md)
- [Identity Threat Model](security/identity-threat-model.md), [Authorization Trust Boundaries](security/authorization-trust-boundaries.md), and [Approval Security Contract](security/approval-security-contract.md)
- [MCP Threat Model](security/threat-model.md) & [Supply-Chain Threat Model](security/supply-chain-threat-model.md) & [Runtime Threat Model](security/runtime-threat-model.md)
- [Trust Boundaries](security/trust-boundaries.md) & [Runtime Trust Boundaries](security/runtime-trust-boundaries.md)
- [Sandbox Security Contract](security/sandbox-security-contract.md) & [Profile Validation Contract](security/profile-validation-contract.md) & [Executable Authorization Contract](security/executable-authorization-contract.md)
- [Filesystem](security/filesystem-confinement-contract.md), [Network](security/network-confinement-contract.md), [Process](security/process-confinement-contract.md), [Resource](security/resource-confinement-contract.md), and [Secret Confinement Contracts](security/secret-confinement-contract.md)
- [Server Identity](security/server-identity-contract.md), [Tool Trust State Machine](security/tool-trust-state-machine.md), [Argument Validation](security/argument-validation-contract.md)
- [Package Identity](security/package-identity-contract.md), [Dependency Resolution](security/dependency-resolution-contract.md), [Artifact Integrity](security/artifact-integrity-contract.md), [Provenance](security/provenance-verification-contract.md), [Installation Plan](security/installation-plan-contract.md), and [Installer Enforcement Boundary](security/installer-enforcement-boundary.md)
- [Limitations](security/limitations.md), [Runtime Limitations](security/runtime-limitations.md), [Platform Support](security/platform-support.md), and [Release Verification Contract](security/release-verification-contract.md)

## Engineering & Compatibility Guides

- [Development Guide](engineering/development-guide.md) & [Mission State](engineering/mission-state.md)
- [Environment Capabilities](research/environment-capabilities.md) & [Linux Runtime Capabilities](research/linux-runtime-capabilities.md)
- [Client Compatibility Index](compatibility/README.md) ([Claude Code](compatibility/claude-code.md), [Codex CLI](compatibility/codex-cli.md), [Cursor](compatibility/cursor.md), [Gemini CLI](compatibility/gemini-cli.md), [MCP Inspector & Others](compatibility/mcp-inspector-and-others.md))

## Verification Reports & Evidence

- [Mission 04 Closure Report](verification/mission-04-closure-report.md), [Identity & Auth](verification/mission-04-identity-auth-verification.md), [Capabilities & Approvals](verification/mission-04-capability-approval-verification.md), [Concurrency & Replay](verification/mission-04-concurrency-replay-verification.md), [Fuzz & Mutation (`10/10`)](verification/mission-04-fuzz-mutation-verification.md), [Linux Kernel Canary](verification/mission-04-linux-kernel-verification.md), and [Performance & 10k Endurance](verification/mission-04-performance-benchmark.md)
- [Mission 03.1 Closure Report](verification/mission-03.1-closure-report.md)
- [Confined MCP Gateway Evidence](verification/confined-mcp-gateway-evidence.md)
- [Real Confined `pip` Evidence (`NOT RUN`)](verification/real-confined-pip-evidence.md) & [Real Confined `npm` Evidence (`NOT RUN`)](verification/real-confined-npm-evidence.md)
- [Kernel Assurance](verification/mission-03.1-kernel-assurance.md), [Coverage](verification/mission-03.1-coverage-report.md), [Mutation (`6/6`)](verification/mission-03.1-mutation-report.md), [Fuzzing (`9` targets)](verification/mission-03.1-fuzzing-report.md), [Performance](verification/mission-03.1-performance-report.md), [Endurance (`1,000` runs)](verification/mission-03.1-endurance-report.md), [Scanners](verification/mission-03.1-scanner-report.md)
- [Defect Register](verification/defect-register.md)
