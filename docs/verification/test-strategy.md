# KERNVEIL Verification & Test Strategy (Mission 00)

## Layers Authored

1. **Strict Config & JSON Validation (`internal/config/config_test.go`):** Positive valid config, unknown fields, duplicate keys, trailing tokens, invalid UTF-8, `CONFINED` fail-closed rejection, `default_action: ALLOW` rejection, and `FuzzParseBytes`.
2. **Tool Identity & Drift (`internal/identity/identity_test.go`):** Canonical JSON key sorting, server-scoped isolation (`srv-a` != `srv-b`), and mid-session metadata drift detection.
3. **Policy Engine (`internal/policy/policy_test.go`):** Default-deny, explicit allow, explicit deny overriding allow, `REQUIRE_APPROVAL` fail-closed, unknown operation rejection, concurrent determinism (`-race`), and `BenchmarkPolicyEvaluate`.
4. **Audit Journal (`internal/audit/audit_test.go`):** Durable `fsync` append, restart recovery, 1-bit tamper detection (`VerifyFile` and `OpenJournal` fail-closed), secret canary redaction, concurrent writers, closed-journal failure, and `BenchmarkAuditAppend`.
5. **MCP Wire Protocol (`internal/protocol/protocol_test.go`):** Numeric vs string ID isolation, null ID rejection, duplicate-key rejection, depth cap, bounded oversized line recovery (`ErrFrameTooLarge`), `FuzzParseMessage`, and `BenchmarkParseMessage`.
6. **Subprocess Environment Hygiene (`internal/execution/execution_test.go`):** Loader/secret scrubbing (`LD_PRELOAD`, `WSL_INTEROP`, `NODE_OPTIONS`, `OPENAI_API_KEY`, `GITHUB_TOKEN`).
7. **Supply-Chain Gatekeeper (`internal/supplychain/supplychain_test.go`):** Mock PyPI/npm `httptest` servers verifying PEP 503 normalization, missing package/version, `503`/timeout, malformed JSON, missing timestamps, blocked cross-origin redirects, deterministic 90-day age boundary, denylist monotonicity, and `BenchmarkSupplyChainEval`.
8. **End-to-End & Adversarial Gateway (`tests/integration/gateway_e2e_test.go`, `tests/adversarial/adversarial_test.go`):** Full stdio pipe mediation against synthetic server covering pre-init rejection, authorized call, denied `.env`/unknown tool non-dispatch, mandatory audit failure fail-closed, duplicate-key rejection, server-initiated request blocking, schema drift denial, cancellation race, duplicate request IDs, upstream crash `OutcomeUnknown`, and `BenchmarkGatewayMediatedToolCall`.
9. **CLI Contract (`internal/cli/cli_test.go`):** `version`, `init` (including no-silent-overwrite), `policy validate`, `policy explain`, and `audit verify` exit codes.

## Current Execution Status

On the authoring host (`Windows 11`, `go` not installed), all Go test/fuzz/race/benchmark suites above are **authored and statically import-checked (`0` unused imports)**, and **`NOT RUN`** pending execution on a Go-equipped host.
