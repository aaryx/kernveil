# Tool Integrity Evidence

Components: `internal/fingerprint`, `internal/catalog`, `internal/gateway`.
Platform: Windows AMD64, `go1.27.4`, all commands via `scripts/dev/go.ps1`.

## 1. Fingerprint profile

`kernveil-tool-fingerprint-v1`, SHA-256 over a canonical JSON payload with a fixed field order and
sorted unknown members. Presence flags distinguish absent from `null`. Numbers are lexical.
Bounds: 256 members, 64 KiB definition, 128-byte member names, valid UTF-8 required, trailing bytes
rejected.

## 2. Determinism evidence

| Property | Test | Result |
| --- | --- | --- |
| Same definition → same digest across calls and processes | `TestCompute_StableAcrossRepeatedCalls` | PASS |
| Member order and whitespace are irrelevant | `TestCompute_KeyOrderAndWhitespaceInvariant` | PASS |
| Array order is significant (items reorder) | `TestCompute_MaterialChangesDetected` | PASS |
| Numeric spelling is significant (`1` vs `1.0`) | `TestCompute_MaterialChangesDetected` | PASS |
| Absent vs `null` distinguished | `TestCompute_AbsentVersusNullDistinguished` | PASS |
| Unknown vendor member changes digest | `TestCompute_UnknownMembersBound` | PASS |
| Server identity changes digest | `TestCompute_MaterialChangesDetected` | PASS |
| Invalid definitions rejected | `TestCompute_RejectsInvalidDefinitions` | PASS |
| Oversize/too-many-members/invalid UTF-8/trailing bytes rejected | `TestCompute_RejectsTooManyExtrasAndOversize`, `TestCompute_RejectsTrailingJSONAndInvalidUTF8` | PASS |
| No panics or nondeterminism on arbitrary input | `FuzzComputeDeterministic` (698,292 execs, 22s) | PASS, 0 crashes |

## 3. Catalog evidence

| Property | Test | Result |
| --- | --- | --- |
| Publishing is all-or-nothing; previous generation kept | `TestMission01_CatalogRejectionRetainsPreviousGeneration` (integration) | PASS |
| Duplicate tool names within a server rejected | `TestPublish_DuplicateNamesRejectedAndPriorSnapshotRetained` | PASS |
| Generation ordering and deterministic entry order | `TestPublish_GenerationAndDeterministicOrdering` | PASS |
| Pagination complete and bounded | `TestMission01_CatalogPaginationIsBoundedAndComplete` | PASS |
| Pagination bound enforced | `TestMission01_CatalogPaginationBoundEnforced` | PASS |
| Incomplete refresh never becomes authoritative | `TestMission01_CatalogPaginationFailureIsAuditedAndIgnored` | PASS |
| Unsupported schema keyword fails closed at publish | `TestMission01_UnsupportedSchemaKeywordFailsClosed` | PASS |
| Bounds on tools/schema/description/total bytes; empty name rejected | `TestPublish_ResourceBounds`, `TestPublish_EmptyNameRejected` | PASS |
| Snapshots are immutable after publication | `TestSnapshot_IsImmutableAfterPublication` | PASS |
| Concurrent reads during refresh are race-free | full `-race` suite + endurance run | PASS |

## 4. Metadata change detection

| Scenario | Evidence |
| --- | --- |
| Description change after enrollment | `TestMission01_MetadataChangeInvalidatesTrust`: call denied, 0 extra upstream calls, audit has `TOOL_METADATA_DRIFT` and `TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE`; explicit re-enrollment restores authority |
| Tool removed from catalog | `TestMission01_ToolRemovalDenied`: call denied, 0 extra upstream calls |
| Trust re-enrolled with new fingerprint without `--replace` | rejected (`TestEnroll_RefusesSilentOverwriteAndInvalidFingerprint`) |
| Revocation mid-session | `TestMission01_TrustGatingAndRevocationBlockDispatch` denies after out-of-band revoke; `TestReload_OutOfBandRevocationTakesEffect` |
| Catalog rejected (oversize/duplicate) retains previous generation | `TestMission01_CatalogRejectionRetainsPreviousGeneration` |

## 5. What is *not* proven

- That the upstream implementation matches the fingerprinted metadata (unprovable by metadata).
- That the upstream did not change behaviour between discovery and dispatch.
- That the fingerprint is RFC 8785-conformant (it is a documented narrower profile).

## 6. Commands

```
./.tools/go/bin/gofmt.exe -l internal cmd tests testdata
powershell -NoProfile -File scripts/dev/go.ps1 test -count=1 ./internal/fingerprint ./internal/catalog
powershell -NoProfile -File scripts/dev/go.ps1 test -count=1 ./tests/integration -run Mission01
powershell -NoProfile -File scripts/dev/go.ps1 test -run '^$' -fuzz=FuzzComputeDeterministic -fuzztime=20s ./internal/fingerprint
```
