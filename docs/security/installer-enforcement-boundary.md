# Installer Enforcement Boundary

Implementation: `internal/installer`, CLI `kernveil install apply`.

## 1. Exactly what is mediated

```
kernveil install apply --plan <plan.json> --store <dir> --installer npm --confirm
```

Supported operations, and only these:

| Operation | Command | Arguments (not caller-supplied) |
| --- | --- | --- |
| `npm_ci_lockfile` | configured npm executable | `ci --no-audit --no-fund --prefer-offline [--ignore-scripts]` |
| `pip_install_hashes` | configured pip executable | `install --requirement <abs path> --require-hashes --no-deps --only-binary=:all: --no-input --disable-pip-version-check --no-color` |

`--ignore-scripts` is added when the policy does not allow install scripts (`pip` path is already
wheel-only and hash-required). Arguments come from `BuildSpec`, never from the request.

## 2. Preconditions (all must hold; each failure denies without dispatch)

1. A compiled policy exists; the plan passes `ValidateStrict(now, currentPolicyDigest)`.
2. `--confirm` is present.
3. The request's plan digest equals the loaded plan's digest.
4. A verified artifact store exists and every plan artifact re-verifies from it.
5. `BuildSpec` succeeds: known operation, configured installer for the ecosystem, input inside the
   target directory, input exists, ≤ 8 MiB, and its SHA-256 equals `install_input_digest`.
6. An audit journal is configured.

## 3. Audit ordering

Before the child process starts, the mediator appends `AUTHORIZED_PRE_DISPATCH` and then
`DISPATCHED` (both `ALLOW`, `INSTALL_AUTHORIZED`, with plan ID, plan digest, policy digest,
ecosystem, operation, artifact count/digests, installer command/args). If either append fails, the
child is not started. On completion it appends `SUCCEEDED`, `FAILED` or `UNKNOWN`. The outcome
records the exit code, installed/verified flags and bounded tails only.

## 4. Execution bounds

- `exec.CommandContext` with an argument vector; **no shell**, no string interpolation.
- Working directory = plan `target_dir`; environment built from an explicit allowlist plus the
  configured host environment (`execution.BuildEnv`), never the full ambient environment.
- Lifetime bounded by the mediator timeout; cancellation propagates to the child via context kill.
- Stdout/stderr captured into 64 KiB ring buffers (tail only); no unbounded memory growth.
- Exit code, timeout, cancellation and unknown-error outcomes are distinct reason codes.

## 5. What this boundary is not

- It is **not** OS confinement. The child runs with the invoking user's authority and can read/write
  whatever that user can. No namespaces, seccomp, Landlock, cgroups or network egress control.
- It does not intercept `npm install`, `pip install`, other terminals, other agents, or IDE
  integrations. Only the exact mediated operation above is covered.
- It does not guarantee that a successful package manager exit means the installed code is safe,
  that scripts never ran outside the mediated run, or that post-install imports are harmless.
- It does not prevent a same-user attacker from modifying the store between verification and
  dispatch; it narrows the window and records the digests used.
- `PostVerify` is optional and supplied by the caller; without it, `Verified` stays false even on
  success.

## 6. Outcome vocabulary

`INSTALL_AUTHORIZED`, `INSTALL_DENIED_PLAN|CONFIRMATION|POLICY|AUDIT|ARTIFACT|INPUT|INPUT_CHANGED|
INSTALLER`, `INSTALL_SUCCEEDED|FAILED|CANCELED|TIMEOUT|UNKNOWN|POST_VERIFY_FAILED`.
"Authorized" and "dispatched" are reported separately from "installed"/"succeeded".
