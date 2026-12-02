# Installation Plan Contract

Implementation: `internal/installplan` (tests + `FuzzDecodePlan`), consumed by `internal/installer`.

## 1. Purpose

A plan is the immutable record of *what was verified, under which policy, for which exact
operation*, not a bearer token. Possession of a plan file does not authorize installation; the
mediator re-validates it against the current policy and requires explicit confirmation and the
exact plan digest.

## 2. Schema (version 1)

Top-level fields: `schema_version`, `plan_id` (`kvp-` + first 32 hex of digest), `created_at_utc`,
`expires_at_utc`, `ecosystem`, `environment`, `operation`, `target_dir`, `install_input`,
`install_input_digest`, `root_identity`, `dependency_graph`, `artifacts[]`, `policy_version`,
`policy_digest`, `verification`, `restrictions[]`, `plan_digest`.

`ArtifactRecord`: ecosystem, name, exact version, filename, kind, URL, declared digests, size,
`verified_digest` (the content address of bytes actually hashed), status
(`VERIFIED`/`UNVERIFIED`/`UNSUPPORTED`), `requires_python`, `yanked`.

`Verification`: metadata verified, artifact digest verified, closure established, pinned set
complete, provenance status, vulnerability status, metadata fetch time.

Supported operations: `npm_ci_lockfile` (npm only) and `pip_install_hashes` (PyPI only). Anything
else is `ErrPlanOperation`.

## 3. Integrity

`plan_digest` is SHA-256 over canonical JSON of a fixed field set (schema, times, ecosystem,
environment, operation, target dir, input + digest, root identity, **graph digest**, sorted
artifacts, policy version + digest, verification, restrictions). `plan_id` is derived from it.
`VerifyIntegrity` recomputes both and returns `ErrPlanModified` on any difference.

`Decode` is strict: bounded input, no unknown fields, no duplicate keys, then structure validation.
A plan with a missing/relative target dir, escaping install input, missing artifacts, missing
digests, duplicate artifacts, or a verified artifact whose `verified_digest` is not among its
declared digests is rejected.

## 4. Lifetime and binding

- Default lifetime 15 minutes; maximum 24 hours. Expiry must be after creation.
- `Validate(now, policyDigest)` = integrity + lifetime + not expired + policy digest match.
- `ValidateStrict` additionally requires `artifact_digest_verified`, at least one of
  `closure_established` / `pinned_set_complete`, and every artifact status `VERIFIED`.

The mediator calls `ValidateStrict` with the *current* policy digest, so a policy change after
planning invalidates the plan (`INSTALL_DENIED_PLAN`).

## 5. Input binding

`install_input_digest` is SHA-256 of the exact lockfile/requirements bytes. At apply time the
mediator re-reads the file, recomputes the digest, and denies with `INSTALL_DENIED_INPUT_CHANGED`
before any child process if bytes differ. The input must resolve inside `target_dir` and be ≤ 8 MiB.

## 6. Persistence and reuse

`WriteFile` writes to a temp file in the same directory, fsyncs, chmod 0600, then renames — no
partial plan is visible. Plans may be re-verified freely; applying the same plan twice is not
prevented by the format (the installer's idempotence is the package manager's), and each apply
writes its own authorization/dispatch/completion audit records.

## 7. Non-claims

- A plan does not prove the dependency graph is *complete* beyond the parser's stated completeness
  flags.
- A plan does not confine the installer process.
- A local attacker who can rewrite the plan and recompute its digest can produce a new plan; the
  protection is against accidental or partial modification, not against the authoring user.
