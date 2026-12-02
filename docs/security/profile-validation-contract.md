# Profile Validation Contract (`internal/sandbox`)

**Normative Implementation:** [`internal/sandbox/profile.go`](../../internal/sandbox/profile.go), [`internal/sandbox/hostcontext.go`](../../internal/sandbox/hostcontext.go), [`internal/sandbox/builtin.go`](../../internal/sandbox/builtin.go)

## 1. Layered Validation Model

1. **Strict Parsing (`Decode`):**
   - Rejects inputs > `64 KiB`, empty payloads, duplicate JSON keys at any depth, unknown fields (`DisallowUnknownFields`), and trailing tokens.
2. **Deterministic Structural Validation (`Profile.Validate`):**
   - Runs identically in both the host supervisor and confined stage 2 without reading ambient workload env.
   - Enforces `schema_version == 1`, `mode == CONFINED`, `network == disabled`, all `13` mandatory controls present, explicit non-empty `env_allowlist` with loader/interpreter injection variables dropped/rejected.
   - **Credential & sensitive segment refusal (`rejectsSensitiveRoot`):** Inspects every path segment of `work_dir`, `tmp_dir`, `read_roots`, `write_roots`, `exec_roots`, `read_files`, and `write_files` for `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config`, `.password-store`, `.npmrc`, `.netrc`, `.git-credentials`, or `/root` / `/root/...`.
   - Rejects `/proc` and `/sys` wholesale in `read_roots`, any `/proc` or `/sys` in `write_roots`/`write_files`, and `write_files` inside `exec_roots` or `allowed_executables` inside `write_roots`.
3. **Supervisor Host-Context Validation (`ValidateHostContext`):**
   - Evaluated solely by the trusted supervisor using `ResolveHostContext` (`os/user` real host home & UID plus explicit KERNVEIL storage directories — never profile `env_fixed`).
   - Refuses `HomeDir` granted directly as `work_dir`, `read_roots`, `write_roots`, or `exec_roots` on **both generated and manually authored profiles**.
   - Refuses `write_roots` and `write_files` overlapping `AuditDir`, `StateDir`, `PolicyDirs`, `TrustDirs`, `ArtifactDirs`, or `ProtectedDirs`.
   - Refuses `read_roots` and `read_files` overlapping `AuditDir`, `StateDir`, `PolicyDirs`, `TrustDirs`, or `ProtectedDirs` (keeping `ArtifactDirs` permitted read-only for verified offline installs).

## 2. Digest Binding

- `Profile.Digest()` hashes the canonicalized normalized profile struct (`SHA-256`). Any security-relevant edit changes the digest.
- `ValidateHostContext` errors map deterministically to `SANDBOX_DENIED_PROTECTED_PATH` or `SANDBOX_DENIED_PROFILE` prior to stage-2 fork.
