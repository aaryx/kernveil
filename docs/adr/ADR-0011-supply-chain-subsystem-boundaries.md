# ADR-0011 — Supply-Chain Subsystem Boundaries and Evidence-Only Policy

- Status: Accepted (Mission 02)
- Date: 2026-12-01

## Context

Mission 01 had a single metadata gatekeeper (`internal/registry` + `internal/supplychain`) that could
check existence, allow/deny lists and age. Mission 02 needed identity, graphs, artifacts, provenance,
advisories, plans and installer mediation without destabilizing the MCP gateway or duplicating policy
semantics.

## Decision

1. Add new packages (`pkgid`, `artifact`, `depgraph`, `vuln`, `provenance`, `supplypolicy`,
   `installplan`, `installer`, `cache`, `sbom`) rather than rewriting Mission 01 packages.
2. Make `supplypolicy` an evidence-only evaluator: it performs no I/O and takes a `Candidate` with
   explicit facts. All retrieval happens in `registry`/`vuln`/`provenance`/`artifact` before
   evaluation.
3. Keep the legacy `supplychain` gatekeeper and `config.SupplyChain` compatibility; bridge them with
   `supplypolicy.FromConfig` rather than changing stored configuration.
4. Maintain a one-way dependency direction: evidence packages never import CLI, gateway or installer.
5. Introduce a separate strict JSON policy document (schema 1) instead of overloading `kernveil.json`
   with installer semantics.

## Consequences

- Decisions are reproducible from recorded evidence and unit-testable without network or filesystem.
- Some duplication exists (legacy age checks and new policy), documented and bounded.
- Callers must construct complete evidence; a missing fact becomes a denial, which is the intended
  failure mode.
- No external runtime dependency was added.
