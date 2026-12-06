# Independent Security Review & Pilot Outreach Drafts (`Task 18`)

> [!IMPORTANT]
> **STATUS: `NOT SENT — DRAFT ONLY (PENDING EXPLICIT MAINTAINER AUTHORIZATION)`**  
> Zero emails, GitHub issues, conference submissions, or external outreach messages have been transmitted automatically. Every template below is a maintainer-ready draft requiring explicit human approval prior to sending.

---

## 1. Shared Scope Anchor

- **Repository:** `https://github.com/aaryx/kernveil` (Apache-2.0)
- **Published Baseline:** `v0.8.0-rc.2` (+ Mission 09.1 engineering closure PR)
- **Reviewer Hub:** [docs/security/external-review/README.md](README.md) & [reproduction-guide.md](reproduction-guide.md)
- **Findings Intake:** Private GitHub Security Advisories (`SECURITY.md`) -> [findings-register.md](findings-register.md)

---

## 2. Tailored Draft Templates by Reviewer / Pilot Audience

### Audience A — Linux Kernel & Container Containment Researchers
```text
Subject: Security Review Request — KERNVEIL Linux x86_64 Userns/Landlock/Seccomp Sandbox (v0.8.0-rc.2+)

Hello [Name / Research Team],

We would welcome an adversarial review of KERNVEIL's Linux x86_64 execution sandbox
(internal/sandbox/: 6 namespaces, Landlock ABI>=3, PR_SET_NO_NEW_PRIVS, seccomp-BPF denylist,
stage-1/stage-2 /proc/<pid> attestation handshake, and delegated cgroup v2 telemetry).

Quick reproduction harness (synthetic data only):
  sh scripts/dev/platform-qualification/qualify-linux.sh --require-confined

Known gaps we explicitly want stress-tested:
1. Bare-metal Ubuntu AppArmor unprivileged userns interaction and Fedora SELinux transitions.
2. Symlink/mount-race edges across WorkDir / TmpSubdir / HostContext protected stores.
3. ARM64 confinement design prerequisites prior to implementing native linux/arm64 support.

Review hub: docs/security/external-review/README.md
Private disclosure: https://github.com/aaryx/kernveil/security/advisories/new
```

### Audience B — Go Systems & Supply-Chain Security Engineers
```text
Subject: Independent Code Review Invitation — KERNVEIL Go Supply-Chain Gatekeeper & SSRF Firewall

Hello [Name],

We are preparing KERNVEIL (Go 1.27.4, zero runtime ML/LLM dependencies) for independent pre-1.0
evaluation and would value a focused review of:
- internal/netguard/ (SSRF & DNS-rebinding dial pinning)
- internal/installer/ + internal/supplypolicy/ (fail-closed offline pip/npm plan verification)
- internal/recovery/ (os.OpenRoot bounded rollback and pre-dispatch audit guarantees)

5-minute verification steps: docs/security/external-review/reproduction-guide.md
Dependency & compiled module inventory: docs/security/external-review/dependency-assurance.md
```

### Audience C — Applied Cryptography & Sigstore Provenance Reviewers
```text
Subject: Cryptographic Review Request — KERNVEIL Rooted Sigstore & Ed25519ctx Key/Audit Design

Hello [Name],

Could you challenge KERNVEIL's cryptographic trust boundaries before stable release qualification?
Focus areas:
- internal/provenance/: offline TrustRootStore (sigstore-go), signed root rotation (Ed25519ctx),
  atomic root revocation, and PEP 740 / SLSA v1.x fail-closed bundle binding.
- internal/keyring/, internal/capabilitytoken/, internal/audit/, internal/checkpoint/:
  purpose-separated Ed25519ctx signing, SHA-256 hash chaining, and single-use claim atomicity.

Details & threat limits: docs/security/external-review/README.md (§2–§4) and docs/security/threat-model.md.
```

### Audience D — MCP Client / Ecosystem Maintainers
```text
Subject: Interoperability & Guardrail Feedback — KERNVEIL Stdio MCP Proxy (v0.8.0-rc.2+)

Hello [Team],

We maintain KERNVEIL, an Apache-2.0 zero-trust stdio proxy for MCP servers supporting default-deny
tool policy, schema drift invalidation (CATALOG_STALE), and hash-chained audit trails.

Client integration examples & automated fixture tests live under:
  examples/clients/ and docs/compatibility/mission-09-client-matrix.md

Note: KERNVEIL intentionally supports stdio transport only (ADR-0024). We would appreciate testing
notes from real client harnesses (Claude Code, Cursor, Gemini CLI, Codex CLI, VS Code).
```

### Audience E — Controlled Engineering Pilot Organizations
```text
Subject: Opt-In Synthetic Pilot Package — KERNVEIL Zero-Telemetry Security Runtime

Hello [Engineering Lead],

We have assembled an offline, zero-telemetry pilot kit (examples/pilot/) to evaluate KERNVEIL against
a synthetic MCP server before deciding on any real-world workflow trial:
- Pilot config & expected output: examples/pilot/README.md, expected-output.md
- Structured feedback & clean uninstall steps: examples/pilot/diagnostics-guide.md

Please share only sanitized feedback via the structured checklist in diagnostics-guide.md—never raw
credentials, keys, or proprietary schemas.
```
