# Server Identity Contract (Mission 01)

Status: **IMPLEMENTED** for `GATEWAY` mode on Windows AMD64.
Scope: what KERNVEIL binds authorization to, and what it does **not** prove.

## 1. The three identities that must not be confused

| Identity | Source | Trust status |
| --- | --- | --- |
| **Configured server identity** (`gateway.server_id`) | Local operator configuration file | Trusted local configuration |
| **Upstream self-report** (`serverInfo.name`, `serverInfo.version`) | `initialize` response from the child process | **Untrusted input**, never used for authorization |
| **Executable identity** (path, file hash) | Filesystem observation | **NOT IMPLEMENTED** in Mission 01 |

Authorization decisions are bound to the *configured* server identity only. An upstream
server cannot rename itself into authority. `serverInfo` is recorded as protocol data; if a
`serverInfo.name` disagrees with `gateway.server_id` the gateway logs diagnostics and
continues, because a display name is not an identity claim the gateway accepts.

## 2. What the configured identity binds

`gateway.server_id` is the sole authorization subject for client-to-server tool operations:

- Every policy rule with a non-empty `server_id` matches only that configured identity
  (see `internal/policy`). An empty rule `server_id` is a deliberate wildcard.
- Every tool catalog entry is scoped as `(server_id, tool_name)`; two synthetic servers
  exposing `read` produce two distinct entries with distinct fingerprints.
- Every tool fingerprint input binds `server_id`, so identical tool metadata on two servers
  never produces the same fingerprint.
- Every persisted trust record binds `server_id` together with `tool_name` and fingerprint.

**Invariant:** authorization granted to server A never authorizes server B, even when tool
names, descriptions, schemas, and annotations are byte-identical.

## 3. Launch identity

`execution.command`, `execution.args`, and `execution.working_dir` come from local
configuration. The gateway:

- never passes the command through a shell (`exec.Command`, no `sh -c`/`cmd /c`);
- builds the child environment from `execution.allowed_env` only, stripping loader-injection
  variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`,
  `BASH_ENV`, `ENV`, `GCONV_PATH`, `WSL_INTEROP`);
- uses the configured working directory without path rewriting.

This is *launch control*, not containment: the child keeps the launching user's OS authority.

## 4. Explicit non-guarantees

1. **No executable hashing.** KERNVEIL does not hash the upstream binary, its shared
   libraries, its interpreter, or its dependencies. A binary replaced on disk between
   launch and execution is outside the guarantee.
2. **No interpreter-transitive identity.** For `python`, `node`, or `npx` targets, hashing the
   interpreter (even if it were implemented) would say nothing about the script executed,
   its imports, or its downloaded dependencies.
3. **No cryptographic attestation.** The configured identity is an operator statement, not a
   signature. Anyone who can edit the configuration file can redefine it; configuration
   integrity is a Mission 02/05 concern (signed configuration, external checkpoints).
4. **No confinement.** MCP mediation constrains only traffic that passes through the gateway.
   The upstream process may act directly on the filesystem, network, and OS.
5. **Metadata is not behavior.** See the tool-trust and limitation documents: an upstream can
   behave maliciously without changing any fingerprint-covered metadata.

## 5. Verification evidence

| Claim | Evidence |
| --- | --- |
| Identical tool names on distinct servers remain separate | `TestMission01_ServerIdentitySeparation` |
| Identical metadata yields different fingerprints across servers | `TestCompute_MaterialChangesDetected`, `FuzzComputeDeterministic` |
| Self-reported server name is not an authorization subject | `TestMission01_ServerIdentitySeparation` (server reports a contradictory name and is still denied) |
| Tool identity mismatch fails closed | `TestMission01_ToolRemovalDenied`, `TestTrustAndFingerprintBinding` |
| Launch is non-shell with an allowlisted environment | `internal/execution` tests + `TestBuildEnv*` |

## 6. Residual risk register

| Risk | Severity | Status |
| --- | --- | --- |
| Configured binary swapped after operator approval | High | Open (Mission 02/05: signed config + digest pinning) |
| Interpreter executes unreviewed remote code | High | Open (Mission 03: confinement, network policy) |
| Upstream acts outside mediated traffic | Critical | Open by design (OS confinement is Mission 03) |
| Config file editable by the same principal as the agent | High | Open (Mission 05 integrity) |
