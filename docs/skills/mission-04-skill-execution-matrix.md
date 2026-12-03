# Mission 04 Skill Execution Matrix

**Skill Inventory Integrity Check:** Verified via `powershell -NoProfile -File scripts/skills/verify.ps1` (`20` workspace skills, `45` files valid) and utility suite `scripts/skills/test-utilities.ps1` (`32/32` PASS). Central library `D:\Project\Skills` (`2,185` files) remains byte-for-byte unchanged.

| Workspace Skill | Mission 04 Area Applied | Key Design & Verification Enforcement |
|---|---|---|
| `kernveil-architecture` | `docs/security/identity-threat-model.md`, `authorization-trust-boundaries.md`, `approval-security-contract.md`, `ADR-0017` | Zero-trust domain separation (`mcp_tool_call`, `installer_apply`, `confined_exec`, `admin_approval`), hard `DENY` finality, non-self-approval, no ML/LLM runtime deps |
| `kernveil-go-security` | `internal/keyring`, `internal/capabilitytoken`, `internal/identity` | RFC 8032 `Ed25519ctx` context separation, CSPRNG IDs/salts, `subtle.ConstantTimeCompare`, strict key custody & zero key leakage in public manifests/redacted APIs |
| `kernveil-mcp-protocol` | `internal/gateway` (`handleToolCall`, `_meta.kernveil` stripping) | Strict JSON parsing, fail-closed `-32003` structured approval responses without touching upstream, stripping internal approval metadata prior to upstream RPC |
| `kernveil-durable-storage` | `internal/approval`, `internal/identity/session.go`, `internal/audit` | `0700`/`0600` owner-only stores, atomic temp-write + `fsync` + rename, exclusive `.lock` contention, persistent monotonic `clock-floor.json`, Schema v3 hash chain |
| `kernveil-audit-integrity` | `internal/audit`, `internal/authorization` | Schema v3 domain-separated SHA-256 chain (`key_id`, `capability_id`, `approval_id`, `action_digest`), secret redaction keys, backwards-compatible v1/v2 verification, abort-before-dispatch |
| `kernveil-sandbox-engineering` | `internal/sandbox/hostcontext.go`, `internal/runtimeexec`, `linux_auth_canary_test.go` | `HostContext.WithAuthStores` blocking read/write overlap into `IdentityDir` & `ApprovalDir`, verified against live Linux Landlock + mount namespace |
| `kernveil-cli-engineering` | `internal/cli` (`authz.go`, `cli.go`, `sandbox.go`, `supply.go`) | Deterministic exit codes (`0/1/2/3/4`), redacted `--json`/text inspection, file/stdin token ingestion (`--file`/`--stdin`), zero private-key or signature leakage |
| `kernveil-go-engineering` & `golang-context` | Shared `internal/authorization` & error mapping | Explicit `context.Context` propagation, zero duplicated auth pipeline logic, Go stdlib-only `go.mod` (`CGO_ENABLED=0` cross-builds) |
| `test-driven-development` & `property-based-testing` | All `_test.go` & `_fuzz_test.go` suites | Independent canonical recomputation tests, 32-goroutine race + 10-process OS contention tests, order/canonical stability property checks, fuzz targets |
| `verification-before-completion` | Final verification scripts & CI gates | Full Windows `-race`, WSL2 Linux kernel gate, `govulncheck`, 10s fuzz smoke, `10/10` security mutation kill score, `10,000`-decision endurance, GitHub Actions CI |
