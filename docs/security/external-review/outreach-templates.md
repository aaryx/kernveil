# Independent Security Review Outreach & Engagement Drafts

> [!IMPORTANT]
> **STATUS: `NOT SENT — DRAFT ONLY (PENDING EXPLICIT MAINTAINER AUTHORIZATION)`**  
> Per KERNVEIL governance rules, no unsolicited emails, submissions, or external audit engagements have been sent or initiated from automated engineering runs.

---

## 1. Security Review Request Scope Summary

- **Project:** KERNVEIL — Zero-Trust MCP Firewall, Agent Execution Security Runtime, and Software Supply-Chain Gatekeeper (`https://github.com/aaryx/kernveil`, Apache-2.0)
- **Target Qualification Baseline:** `v0.8.0-rc.2` + Mission 09 hardening (`feature/mission-09-production-qualification` PR against `main`)
- **Explicit Audit Objectives:**
  1. Cryptographic review of `internal/keyring`, `internal/capabilitytoken`, `internal/approval`, `internal/audit`, `internal/checkpoint`, `internal/provenance` (`Ed25519ctx` domain separation, `TrustRootStore` signed rotations, rooted `sigstore-go` OIDC/Fulcio/Rekor verification, `O_CREATE|O_EXCL` claim linearization).
  2. Linux OS containment review of `internal/sandbox` (`CLONE_NEW*`, Landlock ABI >= 3, seccomp-BPF denylist, stage-1/stage-2 `/proc/<pid>` attestation handshake, `HostContext` store separation, cgroups v2 budgets).
  3. Supply-chain & SSRF firewall review (`internal/netguard`, `internal/installer`, `internal/supplypolicy`, `internal/recovery`).

---

## 2. Draft Reviewer Invitation Email / Issue Text

```text
Subject: Request for Independent Security Review Scope — KERNVEIL (Go MCP Firewall & Linux Confinement Runtime, v0.8.0-rc.2+)

Hello [Reviewer / Security Research Team],

We are seeking an independent cryptographic and Linux systems security review of KERNVEIL (https://github.com/aaryx/kernveil), an Apache-2.0 Go runtime providing:
- Default-deny stdio MCP protocol mediation (schema/fingerprint binding, catalog drift invalidation, single-use capabilities)
- Rooted offline Sigstore / PEP 740 verification & SSRF-guarded npm/pip mediation
- Kernel-backed Linux x86_64 execution confinement (6 namespaces, Landlock ABI>=3, seccomp-bpf, no_new_privs, cgroups v2)
- Hash-chained JSONL audit journals and os.OpenRoot-bounded workspace recovery

Review index & reproduction suite: docs/security/external-review/README.md
Threat models & honest limitations: docs/security/threat-model.md, docs/security/limitations.md, docs/security/residual-risk-register.md

Priority challenge areas are listed in Section 4 of docs/security/external-review/README.md. We welcome adversarial PoCs and findings against any trust boundary prior to pursuing a future v1.0.0 GA milestone.

Best regards,
aaryx (KERNVEIL Maintainer)
```
