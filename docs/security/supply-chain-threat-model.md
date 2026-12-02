# Supply-Chain Threat Model (Mission 02)

Scope: package identity → registry metadata → dependency graph → artifact → plan → mediated
installer. Out of scope: OS process confinement, network egress control, other package managers,
and non-mediated installs (Mission 03).

## Assets

- Integrity of the code that will be installed into a project.
- Integrity and confidentiality of the audit trail and trust configuration.
- The verified artifact store.
- Policy and installation-plan integrity (authorization evidence).

## Adversaries

A1. An AI coding agent or human that proposes a package name (possibly hallucinated).
A2. An attacker who registers a name that models or humans reliably invent.
A3. A compromised or malicious package publisher.
A4. A compromised registry response or a network attacker.
A5. A local same-user attacker who can modify files between verification and dispatch.
A6. A malicious dependency introduced transitively, including via non-registry sources.
A7. A caller attempting to reuse, edit or replay an authorization plan.

## Threats and controls

| # | Threat | Control | Residual risk |
| --- | --- | --- | --- |
| T1 | Hallucinated/nonexistent package install | `PACKAGE_NOT_FOUND`/`VERSION_NOT_FOUND` denies; no fallback name substitution | A registered hallucinated name is indistinguishable from a real package by existence alone |
| T2 | Typosquat / lookalike name | Canonicalization + explicit deny/allow lists + age policy | No similarity heuristic; documented |
| T3 | Dependency confusion (internal name resolved from public registry) | Registry identity is bound in `pkgid.Identity`; policy approves registries and hosts; unsupported sources denied | Private-registry support is configuration-only; no automatic credential handling |
| T4 | Compromised publisher pushes a new version | Exact versions only; version-age policy; advisory checks; optional verified provenance | A compromised publisher of an established package can still ship malicious code |
| T5 | Mutable registry metadata | Metadata freshness bound (`max_metadata_age_seconds`), cache TTL/hard expiry, digest verification at install time | Freshness is only as good as the registry's truth |
| T6 | Artifact substitution / truncated download | Streaming SHA-256/512/SRI verification against declared digests; size bound; content-addressed store; installer re-verifies stored bytes | Same-user attacker can replace the store after verification (documented) |
| T7 | Malicious transitive dependency | Bounded lockfile parsing, closure/pinned-set requirements, per-node source and script checks, graph size/depth limits | Only lockfile formats actually parsed; a lockfile can be incomplete or lie |
| T8 | Lifecycle script execution during install | Script-bearing nodes denied unless policy allows; npm args add `--ignore-scripts`; pip profile is wheel-only/hash-pinned | Installed code can still execute later; build backends can run for sdists |
| T9 | Forged provenance | Fail-closed provider; Ed25519 signature over DSSE payload; configured trust roots; subject digest match | No transparency log/Fulcio; key custody is the operator's |
| T10 | Advisory source unavailable | Classified `PROVIDER_UNAVAILABLE`; `require_provider` denies | "No advisories" is not safety |
| T11 | Plan tampering/replay | Deterministic plan digest + ID, strict decode, expiry, policy-digest binding, input-digest binding | A user who can rewrite both plan and digest can still authorize; the CLI accepts only explicit files |
| T12 | Audit suppression before install | Mandatory pre-dispatch and dispatch appends; failure denies with no child process | Journal is local and append-only by convention, not kernel-enforced |
| T13 | Installer argument injection | Arguments derived from validated plan; no shell; fixed operation matrix; env allowlist | The package manager itself may interpret files unexpectedly |
| T14 | Authorization of install treated as success | Separate `AUTHORIZED`, `DISPATCHED`, `SUCCEEDED/FAILED/UNKNOWN` outcomes | Unknown outcomes are recorded as unknown |
| T15 | Denial-of-service via huge metadata/graph | Response size, node/edge/depth/bytes bounds, bounded output tail | Registry latency can still stall a plan within its timeout |

## STRIDE summary

- **Spoofing** — registry identity and provenance signer identity are explicit; unknown signers
  fail closed.
- **Tampering** — digests, plan digest, policy digest, input digest, audit hash chain.
- **Repudiation** — durable authorization/dispatch/completion records with plan and policy IDs.
- **Information disclosure** — no credentials are read or forwarded; URLs with userinfo are
  rejected; installer output is truncated; audit metadata avoids raw command output.
- **Denial of service** — bounded sizes/timeouts; failures deny rather than degrade to allow.
- **Elevation of privilege** — package authorization does not grant terminal or process authority;
  the mediated child still runs as the invoking user.

## Explicitly unmitigated in Mission 02

- A same-user attacker who can rewrite the verified artifact store, the policy, the plan, and the
  audit journal is outside the local threat model; Mission 03/05 address confinement and external
  checkpoints.
- A registry that consistently lies about digests and provenance defeats verification by
  definition; trust anchors are the configured registries and keys.
- Compromised build systems that produce a correctly hashed malicious artifact are not detected.
