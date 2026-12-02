# Tool Trust State Machine (Mission 01)

Package: `internal/tooltrust`. Persistence: single JSON document, digest-protected, atomic replace.
Status: **IMPLEMENTED** on Windows AMD64.

## 1. Why a trust state machine exists

Tool discovery is not trust. An upstream server can advertise any tool, with any schema, at any
time. Mission 01 therefore separates three facts that were previously conflated:

1. **Discovered** — the gateway observed a definition in a `tools/list` result.
2. **Fingerprint-bound** — the definition has a deterministic digest under a named profile.
3. **Trusted** — a human administrator explicitly enrolled *that exact digest*.

Only (3) authorizes protected operations when a rule sets `require_trust: true`.

## 2. States

| State | Meaning | Can satisfy `require_trust` |
| --- | --- | --- |
| `UNKNOWN` | No local record and no observation | No |
| `DISCOVERED` | Observed in catalog, never enrolled | No |
| `TRUSTED` | Enrolled fingerprint equals current fingerprint and profile | **Yes** |
| `CHANGED` | Enrolled, but the current fingerprint or profile differs | No |
| `REVOKED` | Enrolled then explicitly revoked | No |
| `UNAVAILABLE` | Trust store missing, unreadable, or corrupt | No (fail closed) |

`UNAVAILABLE` is a *store-level* condition; every lookup while the store is unavailable refuses
to authorize, even if an in-memory record exists. A store that fails to reload is never treated
as "empty means fine".

## 3. Transitions

```
                (discovery)                 (explicit enroll)
   UNKNOWN ───────────────► DISCOVERED ─────────────────────► TRUSTED
      ▲                          │                               │
      │                          │ (policy requires trust,       │ (metadata change)
      │                          │  never enrolled → deny)       ▼
      │                          │                            CHANGED
      │                          │                               │
      │                          │                        (re-enroll with --replace,
      │                          │                         or revert metadata)
      │                          │                               ▼
      │                          │                            TRUSTED
      │                          │
      └──────────── (record deleted / store reset) ◄───── REVOKED ◄── (explicit revoke)
```

Rules enforced in code:

- `Enroll` requires a non-empty `server_id`, non-empty `tool_name`, and a 64-hex lowercase
  SHA-256 fingerprint. Anything else is rejected before persistence.
- Enrolling over an existing `TRUSTED` record with a **different** fingerprint is rejected
  unless `Replace` is set. There is no silent trust overwrite.
- `Revoke` moves an existing record to `REVOKED`; revoking an unknown tool is an error, not a
  no-op success.
- Re-enrolling a `REVOKED` record requires `Replace`.
- `Evaluate` returns `CHANGED` when the fingerprint differs **or** the profile version differs.
  A profile upgrade therefore invalidates trust deliberately rather than silently.

## 4. Persistence contract

| Property | Behaviour |
| --- | --- |
| Format | `{"schema_version":1,"records":[...],"digest":"<sha256>"}` |
| Integrity | Digest covers the canonical serialization of `schema_version` + records; a mismatch marks the store `UNAVAILABLE` |
| Atomicity | Write to a temp file in the same directory, `fsync`, then `os.Rename` over the target |
| Concurrency | In-process mutex; save serializes a snapshot |
| Reload | On every operation, the store compares file mtime and size; out-of-band edits (including revocation by another process) are picked up in-session |
| Corruption | Unparseable document, unknown schema version, or digest mismatch → `UNAVAILABLE`, all protected calls denied, diagnostic recorded |
| Missing file | Treated as an empty store **only** when the file never existed; a deleted previously-existing file is a store error |

Trust is persisted only by explicit CLI action (`kernveil trust enroll|revoke`). The MCP data
path can read trust state but never writes it.

## 5. Change detection and audit

When catalog refresh changes a trusted tool's fingerprint the gateway records
`TOOL_METADATA_DRIFT` and `TRUST_BINDING_INVALIDATED_BY_METADATA_CHANGE`, and subsequent
`require_trust` calls are denied with `POLICY_TRUST_REQUIRED`/`POLICY_TRUST_STATE_INVALID`
until an administrator re-enrolls. Pending requests that were already authorized are not
retroactively rewritten; the authorization record binds the catalog generation and fingerprint
that were current at decision time (see `docs/security/security-invariants.md`).

## 6. Non-goals

- No autonomous approval. No model, heuristic, or upstream claim can create `TRUSTED`.
- No trust inheritance across servers, tools, or profile versions.
- No claim that `TRUSTED` means "safe": it means "this exact advertised definition is the one a
  human approved". Behaviour is unconstrained — see `docs/security/limitations.md`.

## 7. Evidence

| Test | Purpose |
| --- | --- |
| `TestEnroll_RefusesSilentOverwriteAndInvalidFingerprint` | Overwrite and input validation |
| `TestStateMachine_TrustedExactFingerprintOnly` | Exact fingerprint + profile match |
| `TestReload_OutOfBandRevocationTakesEffect` | mtime/size reload |
| `TestCorruption_FailsClosed`, `TestReload_CorruptedStoreFailsClosedMidSession` | Digest/schema corruption → UNAVAILABLE |
| `TestPersistence_RoundTripAndRestart` | Restart recovery |
| `TestMission01_TrustGatingAndRevocationBlockDispatch` | End-to-end gating and revocation |
| `FuzzTrustRecordDecoding` | Decoder robustness (no panic, no trust grant) |
| `mission01-mutation-tests.ps1` M05/M06 | Silent overwrite and exact-match invariants |
