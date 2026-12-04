# ADR-0021: Go Module Identity Alignment (`github.com/aaryx/kernveil`)

**Status:** Accepted (`Mission 07`, `M07-004`)
**Date:** `2026-12-04`
**Supersedes / Clarifies:** `go.mod` module coordinate from Mission 00 (`github.com/kernveil/kernveil`)

## Context

- During Mission 00 (pre-GitHub repository creation), `go.mod` and internal Go imports used the placeholder path `github.com/kernveil/kernveil`.
- In Mission GIT-01, the authorized public GitHub repository was established at `https://github.com/aaryx/kernveil` (`git remote origin`: `https://github.com/aaryx/kernveil.git`).
- Retaining `github.com/kernveil/kernveil` in `go.mod` breaks standard Go distribution workflows:
  1. `go install github.com/aaryx/kernveil/cmd/kernveil@<version>` fails if `go.mod` declares a different module path than the VCS repository URL.
  2. Generated SPDX / CycloneDX SBOMs, `govulncheck`, Go module proxy (`proxy.golang.org`), and SLSA build provenance attestations (`actions/attest-build-provenance` bound to `github.com/aaryx/kernveil`) reflect split package coordinates.
  3. Downstream tooling and users inspecting `kernveil version --json` or module metadata cannot cleanly trace source provenance back to `https://github.com/aaryx/kernveil`.

## Decision

1. Align `go.mod` module declaration and all internal Go imports across `cmd/`, `internal/`, `tests/`, and live documentation/tooling to **`github.com/aaryx/kernveil`**.
2. Keep cryptographic domain separation prefixes (such as `KERNVEIL-...` / `kernveil-tool-fingerprint-v1` / `Ed25519ctx` context labels) completely **unchanged** so zero persisted test fixtures, capability domains, or audit/checkpoint/evidence verification contracts break.
3. Preserve frozen historical verification reports (`docs/verification/mission-0*`, `docs/skills/research-evidence/`) and integrity-locked skill files (`skills.lock.json` / `.agents/skills/`) untouched except where new Mission 07 verification documents record the migration explicitly.

## Consequences

- `go list -m all` now resolves solely `github.com/aaryx/kernveil` (`0` external dependencies preserved).
- `go install github.com/aaryx/kernveil/cmd/kernveil@<ref>` and release build metadata resolve directly against the canonical GitHub repository.
- Any external checkout referencing old `github.com/kernveil/kernveil` imports must update import paths to `github.com/aaryx/kernveil` (no Go release tag existed prior to Mission 07 `v0.7.0-rc.1`).
