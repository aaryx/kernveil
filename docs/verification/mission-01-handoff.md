# KERNVEIL — Mission 01 Handoff

**From:** Mission 00.1 (Verified Windows Foundation)  
**To:** Mission 01 (awaiting explicit user prompt)  
**Readiness Status:** **CONDITIONAL GO** (`windows/amd64` runtime, `-race`, fuzzing, security mutations, and CLI/proxy acceptance verified; Linux runtime execution deferred pending Linux host / CI runner)

## Verified Baseline Entering Mission 01

1. **Workspace Verification Gate:** Run `powershell -NoProfile -File scripts/dev/verify.ps1` at session start to confirm build, vet, cross-builds, `-race`, `coverage.out`, `govulncheck`, and skill integrity.
2. **Real Product Surface Verified (`windows/amd64`):**
   - `cmd/kernveil` & `internal/cli` (`version`, `doctor`, `init`, `policy validate/explain`, `proxy`, `package check`, `audit list/verify`)
   - `internal/gateway` + `internal/protocol` + `internal/identity` + `internal/policy` (`GATEWAY` default-deny + `MONITOR` mode + tool metadata drift blocking)
   - `internal/execution` (safe `exec.Command` arg separation, stripped `BuildEnv`, stderr ring buffer, `Shutdown()`)
   - `internal/registry` + `internal/supplychain` (HTTPS-only metadata gatekeeper, PEP 503 & npm scoped normalization, age policy)
   - `internal/audit` (pre-dispatch fail-closed append, recursive pre-hash redaction, SHA-256 hash chain verification)

## Carryover Items Recommended for Early Mission 01 / CI Execution

1. **Linux Runtime Execution:** Run `go test -race -count=1 ./...` and `mockmcp` subprocess endurance on GitHub Actions `ubuntu-latest` or a provisioned Linux/WSL2 host to verify [`internal/execution/exec_unix.go`](file:///d:/Project/KERNVEIL/internal/execution/exec_unix.go) (`Setpgid` process-group kill) live.
2. **Streaming / Reader Audit Fuzzer Optimization:** Extract an `io.Reader`-backed audit chain verifier so `FuzzAuditVerifyLine` runs at >`10,000/sec` instead of `7/sec` per-temp-file Windows I/O.
3. **Host Stderr Pipe Drain Guidance:** Document in user docs that MCP hosts launching `kernveil proxy` must drain `stderr` asynchronously (verified during 1,000-call endurance test).
4. **Optional Extra Static Analyzers:** Add `gosec` / `golangci-lint` once available in CI or `.tools/bin`.
5. **Unimplemented Scope (Do Not Claim Early):** `CONFINED` OS sandboxing (Mission 03), approval backends (`REQUIRE_APPROVAL`), installer interception, digest/Sigstore/SLSA verification.
