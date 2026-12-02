# Secret Confinement Contract

Enforcement: explicit environment allowlist, pinned fixed values, dangerous-name rejection, filesystem
grants that exclude credential paths, and no host `/proc`. Verified on
`6.6.87.2-microsoft-standard-WSL2`.

## 1. Guaranteed properties

- The workload does not inherit the host environment. `Profile.Environment(hostEnv)` starts from
  `env_fixed`, then adds only variables named in `env_allowlist`.
- A fixed value always wins: if the host sets `PATH` and the profile pins `PATH`, the pinned value is
  used. (This was a real defect — the host previously overrode pinned values — fixed and covered by
  `TestProfileEnvironmentNeverLeaksAmbientSecrets`.)
- Dangerous names are dropped even if listed. The exact set is `dangerousEnv` in
  `internal/sandbox/profile.go`: `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_DEBUG`,
  `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `NODE_OPTIONS`, `NODE_PATH`, `BASH_ENV`, `ENV`,
  `GCONV_PATH`, `WSL_INTEROP`, `WSL_DISTRO_NAME`, `PERL5LIB`, `RUBYOPT`,
  `JAVA_TOOL_OPTIONS`. Other variables such as `SSH_AUTH_SOCK` or `KUBECONFIG` are excluded by
  simply not being on the allowlist; they are not special-cased, and a profile that deliberately
  allowlists one will pass it through.
- Credential locations are outside every grant in generated profiles. Two layers enforce this:
  1. **Generation** (`sandbox init`, supervisor side, where the real home is known): the workspace
     and any writable root may not be the user's home directory.
  2. **Validation** (identity-free, so stage 2 accepts exactly what the supervisor accepted): a read
     or write root whose final path element is a credential store — `.ssh`, `.aws`, `.gnupg`,
     `.kube`, `.docker`, `.config`, `.password-store`, `.npmrc`, `.netrc`, `.git-credentials` — is
     refused, as are `/` and the audit journal / session state directories.
  A workspace inside the home directory (for example `~/project`) stays valid; the home directory
  itself and credential stores do not.
- `/proc` is not granted, so `/proc/<pid>/environ` of host processes is unreadable from inside.
- Measured: a synthetic `KERNVEIL_TEST_CANARY=canary-secret` and `SSH_AUTH_SOCK` in the host
  environment are absent inside the boundary, and the pinned `PATH` is used.

## 2. What "secret confinement" does not mean

- It does not scrub secrets a workload is legitimately given. If a profile allowlists
  `GITHUB_TOKEN`, the workload gets it.
- It does not protect files an operator explicitly grants as read roots. A grant is a decision.
- It does not detect secrets in granted files. There is no content scanning.
- It does not remove secrets from the host's own audit or session records; the journal records
  metadata (profile digest, executable, outcomes), not environment values. Environment keys are
  recorded, values are not.

## 3. Verification points

- `TestProfileEnvironmentNeverLeaksAmbientSecrets` (portable unit test): allowlist filtering, fixed
  precedence, dangerous-name rejection.
- `TestEnvironmentAllowlistDropsAmbientSecrets` (native kernel test): canary and `SSH_AUTH_SOCK`
  absent, pinned `PATH` present, measured inside a real launch.
- Mutation `M5` (ignore the allowlist) is killed by these tests.
- `TestProfileRejectsPermissiveShapes` covers home-directory and root read roots being rejected.
