# ADR-0001: Go Version, Module Structure, and Zero External Runtime Dependencies

**Status:** Accepted (Mission 00)

## Context
KERNVEIL is a security-critical single binary that must be deterministic, auditable, portable across Linux/WSL2/Windows, and free of unreviewed supply-chain risk. On the initial authoring host, `go` and C compilers (`gcc`/`clang`) are absent, while `go.dev` shows `go1.27.4` and `go1.26.11` as current stable releases.

## Decision
1. Initialize `go.mod` with `go 1.24.0` baseline compatibility using **only the Go standard library** (zero external `require` dependencies).
2. Structure the codebase as a modular monolith (`cmd/kernveil` + `internal/*`).

## Alternatives Considered
- Pulling third-party CLI, YAML, policy, SQLite, and MCP SDK packages immediately. Rejected in Mission 00 because: (a) offline/no-Go authoring cannot verify remote `go.sum` hashes locally, (b) third-party transitive trees expand supply-chain surface before Mission 02 vetting exists, and (c) pure stdlib cleanly covers every Mission 00 requirement.

## Consequences
- Zero `go.sum` supply-chain exposure, `CGO_ENABLED=0`-compatible static builds, and compatibility across Go 1.24–1.27+.
- Future missions (e.g., Landlock/seccomp in Mission 03 or Sigstore in Mission 02) may introduce vetted dependencies via dedicated ADRs.
