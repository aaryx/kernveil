# ADR-0008: Immutable Tool Catalog and Versioned Fingerprint Profile

Status: Accepted (Mission 01)
Supersedes: nothing. Extends ADR-0003 (protocol) and the M00 `internal/identity` registry.

## Context

Mission 00 detected tool-schema drift with a single digest computed from name, description,
input schema, and annotations, stored in a session-scoped registry. That was enough to notice a
change during one session, but not enough to:

- bind a definition to the *configured server identity*;
- survive restarts and pagination;
- distinguish "absent" from "null" or bind unknown/vendor metadata;
- reject oversized or structurally hostile definitions before they entered authorization;
- serve as a stable, versioned trust subject.

## Decision

1. **Added `internal/catalog`**: an immutable snapshot per publish with a monotonic generation,
   bounded size, duplicate rejection, and all-or-nothing semantics. A failed refresh never
   replaces the previous generation; incomplete discovery never becomes authoritative.
2. **Added `internal/fingerprint`** with profile `kernveil-tool-fingerprint-v1`:
   - fixed field order: profile version, server id, name, description, input schema, output schema,
     annotations, then remaining members sorted by name;
   - presence flags for absent-vs-null;
   - lexical number preservation (`1` ≠ `1.0` ≠ `1e0`);
   - sorted object keys, significant array order;
   - strict UTF-8, no trailing bytes, bounded members/bytes;
   - SHA-256 over the canonical payload.
3. **Fingerprints bind server identity**, so identical metadata on two servers never collides.
4. **Not RFC 8785.** RFC 8785 (JCS) canonicalizes arbitrary JSON with ECMAScript number rules.
   KERNVEIL binds a narrower, documented field set and preserves numeric spelling deliberately.
   Claiming JCS conformance would be false; a future JCS profile must be a new version that
   invalidates stored trust.
5. **Discovery is not authorization.** Catalog entries carry fingerprints and generation, never
   permission.

## Consequences

- Trust records can name an exact, reproducible definition.
- Metadata changes are detectable across restarts and pagination.
- A tool whose schema uses unsupported JSON Schema keywords cannot enter a catalog when validation
  is enabled (fail closed at publish), rather than being silently unenforced.
- Two digest profiles now exist in the tree (legacy `identity.FingerprintTool` and the new
  profile). The gateway treats only the catalog profile as a trust subject; the legacy digest is
  used for session drift signalling. Consolidation is recorded as defect D-01-07.
- Numbers spelled differently but numerically equal produce different fingerprints; operators must
  re-enroll if an upstream reformats a schema. This is documented rather than "fixed" because the
  alternative (normalizing numbers) would hide real schema rewrites.

## Evidence

`docs/verification/tool-integrity-evidence.md`, `TestCompute_*`, `FuzzComputeDeterministic`,
mutation M08, `TestMission01_CatalogRejectionRetainsPreviousGeneration`.
