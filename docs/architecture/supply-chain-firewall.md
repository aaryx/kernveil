# Software Supply-Chain Firewall Architecture

## 1. Position in the product

Mission 01 mediates MCP tool calls. Mission 02 adds a second, independent boundary: a package
verification and controlled-installation pipeline that runs *before* a package manager is allowed
to change a project. The two boundaries share the audit journal and the deterministic policy style,
but neither grants authority to the other.

```
intent (CLI) → identity → registry metadata → dependency graph → advisory/provenance
      → deterministic policy → exact artifact verification → immutable plan
      → explicit confirmation → durable pre-dispatch audit → installer (no shell)
      → bounded outcome → completion audit
```

Enforcement exists only on this path. KERNVEIL does not intercept `npm install` typed in a terminal,
other agents' processes, or OS-level package operations; that is Mission 03.

## 2. Packages and dependency direction

| Package | Responsibility | Depends on |
| --- | --- | --- |
| `internal/pkgid` | ecosystem-aware identity, exact-version classification, registry binding, purl | stdlib |
| `internal/registry` | bounded PyPI/npm metadata clients, artifact/dependency extraction | `pkgid`, `artifact` |
| `internal/artifact` | digest/SRI parsing, streaming verification, content-addressed store, host-restricted fetcher | stdlib |
| `internal/depgraph` | bounded npm lockfile / hash-pinned requirements parsing, graph digest | `pkgid` |
| `internal/vuln` | OSV provider abstraction, deterministic merge, stated severity | `pkgid`, `artifact` |
| `internal/provenance` | fail-closed provider interface, Ed25519 DSSE/in-toto profile | `artifact` |
| `internal/supplypolicy` | validated policy document, deterministic evaluator, reason codes | all evidence packages |
| `internal/installplan` | immutable digest-bound plan, strict decode, expiry/policy binding | `depgraph`, `artifact`, `pkgid` |
| `internal/installer` | mediation, spec construction, audit ordering, bounded execution | `installplan`, `supplypolicy`, `audit` |
| `internal/cache` | bounded, integrity-checked metadata cache | stdlib |
| `internal/sbom` | CycloneDX 1.5 export from a verified plan | `installplan` |
| `internal/supplychain` | Mission 01 metadata gatekeeper (kept; age/allow/deny only) | `registry`, `policy` |
| `internal/cli` | commands, JSON output, exit codes | all of the above |

No package imports `internal/cli`, `internal/gateway`, or `internal/installer` except the CLI and
tests. `supplypolicy` never performs I/O; it evaluates supplied evidence. That keeps decisions
reproducible from recorded inputs.

## 3. Evidence-first design

Every evaluator input is explicit evidence:

- `pkgid.Identity` — what was requested, what it normalized to, which registry is bound.
- `supplypolicy.Candidate` — metadata presence/freshness, ages, artifact declarations and the
  digest KERNVEIL actually computed, provenance result, advisory result, optional graph,
  install-script flag, classified lookup error.
- `installplan.Plan` — the graph, exact versions, artifact digests, policy version/digest, input
  digest, verification flags, creation/expiry.

A decision can be replayed from these records without contacting a registry. A missing field is a
failure, never a default allow.

## 4. Trust boundaries

1. **Registry → KERNVEIL.** Registry JSON is untrusted input. It is size-bounded, strictly decoded,
   and never supplies the download destination that KERNVEIL uses: artifact URLs must match the
   configured registry hosts and HTTPS, with redirects restricted to the same host.
2. **Publisher → artifact.** Digests declared by the registry are compared with bytes KERNVEIL
   streams and hashes. Provenance, when required, must be signed by a configured key and bind the
   same digest.
3. **KERNVEIL → installer.** The command and every argument are derived from the validated plan and
   compiled policy. No shell, no caller-supplied arguments, restricted environment, bounded output
   and lifetime.
4. **Installer → filesystem.** **Not isolated.** The child runs with the invoking user's authority.
   KERNVEIL verifies inputs and bounds behavior; it does not confine the process.
5. **Cache → decision.** Cache records are integrity-checked and age-bounded; a corrupt or expired
   record is unavailable, not trusted.

## 5. Determinism and concurrency

- Policy evaluation is pure and total; failures are collected in a fixed evaluation order, so the
  primary reason is stable for identical evidence.
- Plan digests use canonical JSON over a fixed field set with sorted artifacts/nodes.
- Registry work is sequential per plan today; concurrency exists in tests/endurance and in the
  cache's mutex-guarded reads. No unbounded goroutine fan-out is created.
- The installer's audit journal serializes appends under its own lock; the mediator is safe for
  concurrent `Apply` calls in the sense that journal appends and plan reads are immutable, but the
  supported operational model is one apply per plan.

## 6. Failure semantics

| Condition | Result |
| --- | --- |
| Registry timeout/5xx | classified `REGISTRY_UNAVAILABLE`; no allow |
| Package/version absent | `PACKAGE_NOT_FOUND` / `VERSION_NOT_FOUND` |
| Metadata incomplete | `METADATA_INCOMPLETE` or `VERIFICATION_REQUIRED` |
| Stale metadata | `METADATA_STALE` when policy bounds age |
| Digest absent/mismatch | `ARTIFACT_MISSING` / `ARTIFACT_DIGEST_MISMATCH` |
| Provenance absent/unverifiable | `PROVENANCE_REQUIRED` |
| Provider down when required | `VULNERABILITY_PROVIDER_UNAVAILABLE` |
| Unsupported source/constraint | `DEPENDENCY_SOURCE_DENIED` / `VERSION_CONSTRAINT_UNSUPPORTED` |
| Audit append fails | `INSTALL_DENIED_AUDIT`, no dispatch |
| Installer outcome unknown | `INSTALL_UNKNOWN` + `UNKNOWN` audit outcome |

## 7. Related documents

- `docs/security/supply-chain-threat-model.md`
- `docs/security/package-identity-contract.md`
- `docs/security/dependency-resolution-contract.md`
- `docs/security/artifact-integrity-contract.md`
- `docs/security/provenance-verification-contract.md`
- `docs/security/installation-plan-contract.md`
- `docs/security/installer-enforcement-boundary.md`
- ADR-0011 … ADR-0014 in `docs/adr/`
