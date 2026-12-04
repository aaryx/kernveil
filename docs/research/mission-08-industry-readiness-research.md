# Mission 08 Industry Readiness Research (`M08-002`)

**Scope:** Authoritative upstream ecosystem verification across Sigstore/TUF provenance, security standards, MCP clients/SDKs, OS sandboxing/policy engines, static analyzers, and release verification tooling.

## 1. Upstream Tooling & Reference Matrix (Queried via `gh api`, `2026-12-04`)

| Project | Latest Release (`gh api`) | License | Role / Comparison to KERNVEIL |
|---|---|---|---|
| `sigstore/sigstore-go` | `v1.4.1` (`2026-11-22`) | `Apache-2.0` | **Selected Option A candidate** for rooted in-process X.509/Fulcio/Rekor/DSSE/SLSA verification (requires Go `>= 1.27.0`; evaluated for CVEs cleanly via `govulncheck`). |
| `sigstore/cosign` | `v3.1.6` (`2026-12-04`) | `Apache-2.0` | Upstream artifact signing CLI used in release workflow (`sign-blob`) and optional host bootstrap verification (`cosign verify-blob`). |
| `sigstore/root-signing` | `v0.0.3` (`2024-03-19`, active commits `2026-12-04`) | `Apache-2.0` | Authoritative TUF repository publishing `trusted_root.json` for Sigstore Public Good Fulcio, Rekor, and TSA roots. |
| `theupdateframework/go-tuf` | `v2.6.0` (`2026-11-27`) | `Apache-2.0` | Reference Go TUF client (pulled cleanly by `sigstore-go` when updating trust roots; avoids custom TUF cryptography). |
| `in-toto/attestation` | `v1.2.0` (`2026-03-18`) | Upstream protobuf/spec | Defines in-toto Statement v1 and SLSA/SCVS predicate protobuf contracts. |
| `modelcontextprotocol/go-sdk` | `v1.9.0` (`2026-11-30`) | Upstream SDK | Reference MCP Go SDK; KERNVEIL uses narrow hardened stdio framing (`ADR-0003`) to avoid implicit unvalidated schema extensions and assess Streamable HTTP (`ADR-0020`). |
| `containers/bubblewrap` | `v0.13.1` (`2026-10-14`) | `LGPL-2.0-or-later` | Linux user-namespace sandbox; no Landlock/seccomp-policy/MCP mediation/audit chain built in. |
| `landlock-lsm/go-landlock` | `v0.11.2` (`2026-11-10`) | `MIT` | Focused Go Landlock wrapper; KERNVEIL implements raw Landlock ABI + 6 namespaces + seccomp-BPF + cgroups v2 + attestation handshake (`linux/amd64`). |
| `open-policy-agent/opa` | `v1.23.0` (`2026-11-26`) | `Apache-2.0` | General-purpose Rego evaluator; larger expression surface vs KERNVEIL's fixed deterministic `DENY`-overrides-`ALLOW` ruleset (`ADR-0004`). |
| `cedar-policy/cedar` | `cedar-policy-symcc-v0.9.1` (`2026-11-25`) | `Apache-2.0` | Formal policy language (Rust); compared against KERNVEIL capability/policy enforcement boundaries. |
| `ossf/scorecard` | `v5.7.0` (`2026-11-19`) | `Apache-2.0` | Automated OpenSSF repo posture checks (SHA pinning, workflow token scoping, branch/security policy). |
| `google/osv-scanner` | `v2.7.1` (`2026-11-09`) | `Apache-2.0` | Lockfile & SBOM vulnerability scanner using OSV database. |
| `golangci/golangci-lint` | `v2.15.0` (`2026-10-16`) | `GPL-3.0` | Development-time linter only (kept strictly out of `go.mod` / runtime binaries). |

## 2. Standards & Verification Boundaries

- **NIST SP 800-218 (SSDF), NIST SP 800-207 (Zero Trust), OWASP ASVS, OWASP MCP Top 10, SLSA v1.x:** Treated strictly as engineering gap-analysis frameworks in `M08-034`, **never** claimed as formal third-party certifications.
- **Rooted Sigstore Architecture Decision Preview (`M08-006`):** Prior placeholder zero-module posture prevented full Fulcio X.509 chain + Rekor transparency log verification in `internal/provenance`. Mission 08 prioritizes cryptographic correctness over retaining `0` external Go modules by evaluating `sigstore/sigstore-go` (`Apache-2.0`) under strict isolated `go list -m all` + `govulncheck` + SBOM tracking.
