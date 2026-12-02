# ADR-0014 — CycloneDX 1.5 with Explicit Resolved-Not-Installed Scope

- Status: Accepted (Mission 02)
- Date: 2026-12-01

## Context

Mission 02 can export a dependency inventory from a verified installation plan. It cannot observe
what a package manager actually installed, and it must not imply that it can.

## Decision

1. Emit CycloneDX 1.5 JSON (not SPDX) for the first exporter: compact, widely consumed, supports
   purl, hashes and dependency relationships.
2. Export only from a plan that passes `VerifyIntegrity` and has `ArtifactDigestVerified`; reject
   unverified or modified plans.
3. Label the document `kernveil:inventory_scope=RESOLVED_NOT_INSTALLED`, plus
   `kernveil:artifact_verification` and `kernveil:installation_plan` (plan ID:digest) properties.
4. Derive the serial number deterministically from the plan digest; validate component/hash/dependency
   consistency before writing.
5. Never fabricate installed-state evidence; post-install inventory belongs to a later mission.

## Consequences

- Consumers get a reproducible, scoped inventory suitable for review and diffing.
- The document is not a claim of installed software or of complete closure beyond the plan's recorded
  verification flags.
- SPDX support, if needed, is a separate exporter.
