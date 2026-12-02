# Mission 02 Handoff

From Mission 01 (closed, Windows AMD64). Read this before designing package-install enforcement.

## 1. What exists and can be trusted as a base

| Capability | State | Where |
| --- | --- | --- |
| Strict config | Stable, tested | `internal/config` |
| Deterministic policy | Stable; DENY constraint inversion now rejected | `internal/policy` |
| MCP mediation + lifecycle | Stable; explicit state machine | `internal/protocol`, `internal/gateway` |
| Capability firewall | Stable, data-driven | `internal/capability` |
| Catalog + fingerprints | Stable, versioned profile | `internal/catalog`, `internal/fingerprint` |
| Tool trust | Stable, persisted, fail-closed | `internal/tooltrust` |
| Argument schema subset | Stable, documented limits | `internal/schema` |
| Audit v2 | Stable; v1 verification preserved | `internal/audit` |
| Package metadata checks | Package age vs version age separated | `internal/registry`, `internal/supplychain` |
| Dev gates | `scripts/dev/verify.ps1`, mutation harness, endurance/latency opt-in tests | `scripts/dev` |

## 2. What Mission 02 must NOT assume

1. **That fingerprints prove code identity.** They bind advertised metadata. Installer interception
   needs artifact identity (tarball digest/SRI), not tool metadata.
2. **That the trust store is trustworthy against a local attacker.** It is digest-protected, not
   signed. If Mission 02 introduces package trust with real consequences, signed configuration (or
   an external root) should be decided early.
3. **That Linux confinement exists.** It does not. Any installer interception runs with the user's
   authority.
4. **That `identity.FingerprintTool` and `fingerprint.Compute` are interchangeable.** They are not
   (D-01-07). Use the catalog profile for anything trust-related; the identity digest is only a
   session drift signal.
5. **That coverage protects you.** Gateway error branches are under-covered (68.5% package-local);
   add tests where you change behaviour.

## 3. Recommended Mission 02 scope (proposal, not authorization)

1. **Artifact identity**: PyPI/npm tarball digest verification against registry metadata; reject
   missing/inconsistent integrity data (fail closed).
2. **Lockfile/§resolution awareness**: parse lockfiles read-only; never resolve or mutate dependency
   graphs implicitly.
3. **Installer interception**: wrap `pip`/`npm` invocation with an explicit allow/deny decision, an
   audit record before execution, and no shell interpolation. Keep it opt-in and documented as
   advisory unless the OS enforces it.
4. **Provenance**: SLSA/Sigstore verification behind an explicit "required" flag, with a clear
   statement of what is verified (artifact + attestation, not maintainer honesty).
5. **Signed policy/trust**: decide whether Mission 02 or 05 owns configuration signing; installer
   enforcement without it can be bypassed by editing trust records.
6. **Linux native execution gate**: run the existing suite on a real Linux host *before* adding
   Linux-only behaviour; keep cross-compilation evidence separate.

## 4. Open technical questions

- Where should artifact digests be stored: audit-only, trust store, or a new content store? (Audit is
  append-only; trust is per-tool.)
- How to represent "package allowed at version X but not Y" without turning policy into a resolver.
- Whether `sandbox_engineering`/Landlock work starts in Mission 02 or waits for Mission 03; the two
  are coupled through process supervision, not through policy.
- How to keep the diagnostic-sink contract honest when adding long-running installer subprocesses
  (stderr volume will be much higher than an MCP server's).

## 5. Known defects to consider

| ID | Severity | Note |
| --- | --- | --- |
| D-01-07 | INFO | Duplicate digest profiles; consolidate or clearly deprecate `identity.FingerprintTool` |
| D-01-09 | INFO | Coverage 82.6% overall; gateway/CLI/registry weakest |
| D-01-08 | LOW | POSIX permission assertion skipped on Windows |

## 6. Evidence to preserve

- `docs/verification/mission-01-*.md` (closure, fuzzing, mutation, performance, endurance, skills).
- `docs/security/*-contract.md` and the ADRs — they define what "trusted" means; changing them is a
  security decision, not a refactor.
- The mutation harness: extend it with package-integrity invariants rather than starting a new one.

## 7. Immediate pre-flight for Mission 02

```
powershell -NoProfile -File scripts/skills/verify.ps1
powershell -NoProfile -File scripts/dev/verify.ps1
powershell -NoProfile -File scripts/skills/test-utilities.ps1
git status --short        # expect: untracked tree, no commits
```

If any of these fail, fix the baseline before adding functionality. Do not re-bootstrap the
toolchain unless `scripts/dev/go.ps1` reports it broken.
