# KERNVEIL Documentation Index

Documentation for architecture decisions, security contracts, threat models, verification evidence, and client compatibility across KERNVEIL (`0.3.1-mission03.1`).

## Architecture & Decisions

- [System Overview](architecture/overview.md) & [Component Boundaries](architecture/component-boundaries.md)
- [Data Flow](architecture/data-flow.md)
- [Unified Execution Runtime (`runtimeexec`)](architecture/unified-execution-runtime.md)
- [Secure Execution Runtime (`sandbox`)](architecture/secure-execution-runtime.md) & [Sandbox Backend](architecture/sandbox-backend.md)
- [Supply-Chain Firewall](architecture/supply-chain-firewall.md)
- [ADR Index (ADR-0001 to ADR-0016)](adr/README.md)
- [Mission 04 Handoff](architecture/mission-04-handoff.md)

## Security Models & Contracts

- [Security Invariants](security/security-invariants.md) & [Security Guarantees](security/security-guarantees.md)
- [MCP Threat Model](security/threat-model.md) & [Supply-Chain Threat Model](security/supply-chain-threat-model.md) & [Runtime Threat Model](security/runtime-threat-model.md)
- [Trust Boundaries](security/trust-boundaries.md) & [Runtime Trust Boundaries](security/runtime-trust-boundaries.md)
- [Sandbox Security Contract](security/sandbox-security-contract.md) & [Profile Validation Contract](security/profile-validation-contract.md) & [Executable Authorization Contract](security/executable-authorization-contract.md)
- [Filesystem](security/filesystem-confinement-contract.md), [Network](security/network-confinement-contract.md), [Process](security/process-confinement-contract.md), [Resource](security/resource-confinement-contract.md), and [Secret Confinement Contracts](security/secret-confinement-contract.md)
- [Server Identity](security/server-identity-contract.md), [Tool Trust State Machine](security/tool-trust-state-machine.md), [Argument Validation](security/argument-validation-contract.md)
- [Package Identity](security/package-identity-contract.md), [Dependency Resolution](security/dependency-resolution-contract.md), [Artifact Integrity](security/artifact-integrity-contract.md), [Provenance](security/provenance-verification-contract.md), [Installation Plan](security/installation-plan-contract.md), and [Installer Enforcement Boundary](security/installer-enforcement-boundary.md)
- [Limitations](security/limitations.md) & [Runtime Limitations](security/runtime-limitations.md)

## Engineering & Compatibility Guides

- [Development Guide](engineering/development-guide.md) & [Mission State](engineering/mission-state.md)
- [Environment Capabilities](research/environment-capabilities.md) & [Linux Runtime Capabilities](research/linux-runtime-capabilities.md)
- [Client Compatibility Index](compatibility/README.md) ([Claude Code](compatibility/claude-code.md), [Codex CLI](compatibility/codex-cli.md), [Cursor](compatibility/cursor.md), [Gemini CLI](compatibility/gemini-cli.md), [MCP Inspector & Others](compatibility/mcp-inspector-and-others.md))

## Verification Reports & Evidence

- [Mission 03.1 Closure Report](verification/mission-03.1-closure-report.md)
- [Confined MCP Gateway Evidence](verification/confined-mcp-gateway-evidence.md)
- [Real Confined `pip` Evidence (`NOT RUN`)](verification/real-confined-pip-evidence.md) & [Real Confined `npm` Evidence (`NOT RUN`)](verification/real-confined-npm-evidence.md)
- [Kernel Assurance](verification/mission-03.1-kernel-assurance.md), [Coverage](verification/mission-03.1-coverage-report.md), [Mutation (`6/6`)](verification/mission-03.1-mutation-report.md), [Fuzzing (`9` targets)](verification/mission-03.1-fuzzing-report.md), [Performance](verification/mission-03.1-performance-report.md), [Endurance (`1,000` runs)](verification/mission-03.1-endurance-report.md), [Scanners](verification/mission-03.1-scanner-report.md)
- [Defect Register](verification/defect-register.md)
