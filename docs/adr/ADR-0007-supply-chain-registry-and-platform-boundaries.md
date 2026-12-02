# ADR-0007: Package Registry Interfaces, Platform Boundaries, and Testing Strategy

**Status:** Accepted (Mission 00)

## Context
Mission 00 implements a non-installing PyPI/npm metadata gatekeeper, portable CLI/gateway behavior on Windows + Linux/WSL2, and comprehensive verification.

## Decision
1. **Registry abstraction (`internal/registry` + `internal/supplychain`):** Define a clean `Client` interface with concrete `PyPIClient` and `NPMClient` implementations using bounded `http.Client` (no `http.DefaultClient`, explicit timeouts, `io.LimitReader`, strict `CheckRedirect` host validation, TLS >= 1.2) and an injected `Clock` function (`func() time.Time`) for deterministic age testing.
2. **Platform build tags:** Isolate OS process-group/signal mechanics behind `//go:build unix` and `//go:build windows` files in `internal/execution`; report `CONFINED` Linux features explicitly unsupported on Windows and unverified until native Linux tests run.
3. **Testing strategy:** Combine table-driven unit tests, adversarial negative tests, concurrency `-race` tests, native `testing.F` fuzz targets, synthetic stdio MCP server E2E tests, and mock HTTP registry tests.

## Consequences
- Deterministic offline testing without contacting live registries or mutating host state; explicit separation of Windows portable checks vs Linux confinement probes.
