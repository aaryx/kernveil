# Tool Trust Persistence Evidence

Component: `internal/tooltrust` (+ CLI `kernveil trust`). Platform: Windows AMD64.

## 1. Storage contract as implemented

- Single JSON document: `{"schema_version":1,"records":[...],"digest":"<hex>"}`.
- Digest is SHA-256 over the canonical serialization of `schema_version` + records.
- Writes: temp file in the same directory → `fsync` → `os.Rename` (atomic replace on the same
  volume). No partial document is ever visible.
- Reads: parse strict, verify schema version and digest. Any failure → store `Broken` and
  `UNAVAILABLE`, which denies every trust-dependent action while leaving non-trust calls to policy.
- Reload: mtime+size check on each `Evaluate`/`List`, so an out-of-band `trust revoke` takes effect
  in a running gateway without restart.

## 2. Test matrix (all executed)

| Scenario | Test | Result |
| --- | --- | --- |
| Enroll then restart (round-trip) | `TestPersistence_RoundTripAndRestart` | PASS — state `TRUSTED` after reopen |
| Out-of-band revocation while open | `TestReload_OutOfBandRevocationTakesEffect` | PASS — state becomes `REVOKED` |
| Corruption at open | `TestCorruption_FailsClosed` | PASS — `UNAVAILABLE`, `Broken()` set |
| Corruption mid-session | `TestReload_CorruptedStoreFailsClosedMidSession`, `TestTrustStateCorruptStoreIsUnavailable` | PASS |
| Save on a corrupt/broken store | `TestBrokenAndSaveOnCorruptStore` | PASS |
| Deleted file after load | `TestDeletedStoreAfterLoadFailsClosed` | PASS — error, not an empty store |
| Unknown and discovered are not trusted | `TestStateMachine_UnknownAndDiscoveredAreNotTrusted` | PASS |
| Revoked cannot authorize | `TestStateMachine_RevokedCannotAuthorize` | PASS |
| Revoked record persists without a fingerprint | `TestRevokedRecordPersistsWithoutFingerprint` | PASS |
| Exact fingerprint + profile required | `TestStateMachine_TrustedExactFingerprintOnly` | PASS |
| Silent overwrite refused | `TestEnroll_RefusesSilentOverwriteAndInvalidFingerprint` | PASS |
| Discovery never overrides an existing record | `TestMarkDiscoveredDoesNotOverrideExistingRecords` | PASS |
| Deterministic record ordering | `TestListDeterministicOrdering` | PASS |
| Decoder robustness | `FuzzTrustRecordDecoding` (7,203 execs, 20s) | PASS, 0 crashes |

Windows note: no file-permission assertion is made on Windows, because `os.FileMode` does not
express Windows ACLs; claiming a 0600 guarantee here would be false (D-01-08).

## 3. End-to-end trust behaviour

| Scenario | Evidence |
| --- | --- |
| Untrusted call denied, 0 upstream calls | `TestReadySession_TrustRequiredGateAndAuditEvidence`, `TestMission01_TrustGatingAndRevocationBlockDispatch` |
| Enrolled call allowed, 1 upstream call | same tests |
| Revoked call denied | `TestMission01_TrustGatingAndRevocationBlockDispatch` |
| Endurance: 6000 trusted calls allowed, 1500 denied | `TestMission01_Endurance` (10,000 ops) |
| Trust records survive the endurance run's gateway restart | endurance harness reopens the store via `tooltrust.Open` |

## 4. Failure semantics

| Failure | Behaviour |
| --- | --- |
| Digest mismatch | `UNAVAILABLE`; all `require_trust` denies; `kernveil trust list` surfaces the error |
| Disk full during save | error returned to CLI, non-zero exit; previous document intact (temp+rename) |
| Concurrent writers | last rename wins; no corruption, but lost update (documented limitation 17) |
| Clock skew in `created_at` | stored as given; trust decisions never depend on timestamps |

## 5. Commands

```
./.tools/go/bin/gofmt.exe -l internal
powershell -NoProfile -File scripts/dev/go.ps1 test -count=1 -race ./internal/tooltrust
powershell -NoProfile -File scripts/dev/go.ps1 test -run '^$' -fuzz=FuzzTrustRecordDecoding -fuzztime=20s ./internal/tooltrust
powershell -NoProfile -File scripts/dev/go.ps1 test -count=1 ./internal/cli -run Trust
```
