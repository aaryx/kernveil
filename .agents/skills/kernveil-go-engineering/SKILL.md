---
name: kernveil-go-engineering
description: "Implement and review idiomatic Go architecture, error handling, resource cleanup, Go testing, benchmarking, pprof profiling, and Go module/dependency management for KERNVEIL."
metadata:
  version: "1.1.0"
  domains: "A F J"
---

# kernveil-go-engineering

## Purpose and Scope

Provide concrete Go engineering guidance for modular architecture, idiomatic design, error handling, deterministic resource cleanup, Go testing, benchmarking/profiling, and Go module/dependency hygiene. Toolchain version and external dependencies are selected in Mission 00, not by this skill.

## Activation Triggers

Use when:
- Structuring Go packages, interfaces, constructors, error types, and resource lifecycles.
- Writing Go unit/integration tests, benchmarks (`benchstat`), or analyzing `pprof`/escape-analysis profiles.
- Managing `go.mod`, `go.sum`, `GOSUMDB`, `go mod verify`, or auditing Go dependencies.

Do not use alone for:
- Goroutine/channel/lock concurrency design (pair with `golang-concurrency` and `golang-context`).
- Subprocess/filesystem/network/crypto security boundaries (pair with `kernveil-go-security`).
- CLI UX/flags/config/logging (pair with `kernveil-cli-engineering`).

## Engineering Guidance

### 1. Idiomatic Go and Modular Architecture
- **Inspect `go.mod` toolchain directive before using newer stdlib APIs** (`os.Root`, `b.Loop()`, `testing/synctest`, `errors.AsType`, `slices`/`maps` helpers, `min`/`max`, `log/slog`). Never assume an unverified Go version.
- **Standard library first:** justify every third-party dependency against stdlib alternatives, attack surface, license compatibility, maintenance health, and transitive closure.
- **Consumer-owned small interfaces & explicit DI:** define small (1–3 method) interfaces at the consumer package, wire concrete implementations via explicit constructors (`NewService(deps...)`), and avoid global mutable state or `init()` side effects.
- **Keep `internal/` boundaries strict:** place non-public policy, gateway, sandbox, and storage engines under `internal/` so external callers cannot bypass mediation invariants.
- **Value semantics & defensive copies:** copying a struct with slice/map/pointer fields aliases backing storage; clone slices/maps (`slices.Clone`, `maps.Clone`) across trust boundaries. Do not blanket-ban nil slices (nil is idiomatic in Go except where JSON `[]` vs `null` contract requires non-nil). Use generics only for demonstrated type-safe reuse, not speculative abstraction.

### 2. Error Handling and Resource Cleanup
- **Never discard errors (`_ = ...`)** on security, I/O, cleanup, or close paths. If a cleanup error is genuinely non-actionable (e.g., closing a read-only file after read completion), document why or combine via `errors.Join`.
- **Intentional wrapping (`%w` vs `%v`):** wrap internal causes with `fmt.Errorf("context: %w", err)` for `errors.Is`/`errors.As` inspection; at external/API/CLI boundaries, redact internal causes (`%v` or mapped public error types) so paths, SQL, and internals never leak.
- **Single-handling rule:** handle an error once (either return it wrapped OR log/report it at the boundary — never log and return the same error at every layer).
- **Error strings:** lowercase, no trailing punctuation, low-cardinality static descriptions with structured context attached separately.
- **Writable resource cleanup:** check `Close()` and `Sync()` errors explicitly via named return + `errors.Join` (`defer func() { err = errors.Join(err, f.Close()) }()`).
- **No `panic` for expected errors:** reserve `panic` for programmer-invariant bugs; recover only at explicit top-level/goroutine/request boundaries and fail closed.

### 3. Go Testing Discipline
- **One `_test.go` per source file** (`foo.go` -> `foo_test.go`; `_test` external package suffix for black-box public API verification).
- **Named table-driven subtests (`t.Run(tt.name, ...)`):** use `t.Helper()` in test helpers, `t.TempDir()` for isolated files, `t.Cleanup(...)` for LIFO deterministic teardown, and `t.Setenv(...)` (non-parallel) for env isolation.
- **Independent parallel tests (`t.Parallel()`):** ensure zero shared mutable state; capture loop variables safely per target Go version.
- **Separate fast unit tests from slow/platform integration tests** with explicit build tags (`//go:build integration` or `//go:build linux`) so CI clearly distinguishes unit pass vs skipped platform probes.

### 4. Benchmarking and Profiling
- **Profile before optimizing.** Never guess hot spots or introduce `unsafe`/complexity without measured evidence.
- **Statistical benchmark discipline:**
  - Place benchmarks in `*_bench_test.go`; use `b.Loop()` (Go 1.24+) or `b.ResetTimer()` + package sink (`b.N`) to prevent dead-code elimination.
  - Measure representative allow, deny, and malformed-input workloads with `-benchmem -count=10` (serial runs on quiet CPU — never run competing benchmarks concurrently).
  - Record `goos`, `goarch`, `cpu`, Go toolchain version, and kernel version; compare repeated runs with `benchstat` and reject non-significant (`~`) deltas.
- **Profiling & compiler diagnostics:** capture `-cpuprofile`, `-memprofile` (`alloc_objects` vs `inuse_space`), `-blockprofile`, `-mutexprofile`, `-trace`, and escape analysis (`go build -gcflags='-m'`). Keep `net/http/pprof` strictly off production/public listeners.
- **Enforcement equivalence:** every optimization on a security path must pass the complete invariant and negative security test suite unchanged.

### 5. Go Module and Dependency Management
- **Ask/ADR before adding any new dependency.** Commit `go.mod` and `go.sum` together; never disable `GOSUMDB` globally without an explicit enterprise mirror ADR.
- **Pin exact versions; never use `@latest` in scripts or CI** without reviewed commit/version updates. Prefer `go mod verify`, `go mod tidy`, and `govulncheck ./...` on every dependency change.
- **Avoid unreviewed `replace` directives in release builds**; audit `go mod graph` and `go mod why -m` for transitive bloat and license compatibility before approving a module.

## Security Invariants

- No runtime ML, LLM APIs, embeddings, vector databases, or inference dependencies.
- Authorization is deterministic, default-deny, and least-privilege; mandatory enforcement fails closed.
- Distinguish Go userspace checks from OS-level containment; never claim platform enforcement from cross-compilation alone (`GOOS=linux go build` is not Linux execution).

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Ignoring `f.Close()` on writable files | Silent data loss when kernel flush fails on close | Combine via named return and `errors.Join` |
| Returning `fmt.Errorf("%w", internalErr)` directly to untrusted MCP/CLI callers | Leaks internal file paths, SQL details, or stack internals | Map to redacted public errors at boundary; log details internally |
| Optimizing based on single `-count=1` benchmark run | Noise dominates delta; introduces complexity for zero real gain | Run `-count=10 -benchmem` serially and compare with `benchstat` |
| Exposing `net/http/pprof` on `http.DefaultServeMux` | Leaks memory/goroutines/secrets if default mux is ever served | Never blank-import `net/http/pprof` in production binaries |
| Blindly running `go get -u ./...` | Silently pulls breaking or compromised minor/major updates | Review changelogs, diff `go.mod`/`go.sum`, run `go mod verify` + `govulncheck` + full tests |

## Required Verification Procedures

1. `gofmt -l .` (clean) and `go vet ./...` (zero issues).
2. `go test -race -count=1 ./...` (record host CGO/race availability explicitly).
3. `go mod verify` and `govulncheck ./...` (when Go module exists in Mission 00+).
4. For performance work: before/after `benchstat` output with hardware/toolchain metadata plus full security regression re-run.

## Explicit Limitations

- Does not select Go toolchain version, module path, or external libraries in Pre-00.1.
- Does not replace OS-level isolation (`kernveil-sandbox-engineering`) or dedicated concurrency/security skills (`golang-concurrency`, `kernveil-go-security`).

## Authoritative References

- [Effective Go](https://go.dev/doc/effective_go)
- [Go Documentation](https://go.dev/doc/)
- [Go Modules Reference](https://go.dev/ref/mod)
- [golang/go](https://github.com/golang/go)
- [golang/tools](https://github.com/golang/tools)

## Acceptance Criteria

- Code is idiomatic, modular (`internal/` boundaries enforced), error-checked on every cleanup/I/O path, and formatted cleanly.
- Every dependency addition is justified against stdlib, license-checked, and checksum-verified (`go.sum`).
- Performance claims cite statistically significant `benchstat` evidence and preserve all security invariants.
