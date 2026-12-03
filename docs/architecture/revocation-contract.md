# Revocation Contract (Mission 04)

## 1. Revocation Scope & Persistence
`approval.Store.RevokeTarget` maintains `revocations.json` (`0600` atomically replaced under lock) indexing entries by `<kind>:<id>`:
- `approval`: Revokes an approval request (`PENDING`/`APPROVED` -> `REVOKED`) and cascades automatically to its bound `capability:<capability_id>`.
- `capability`: Immediately invalidates a specific `kvc-*` token ID.
- `session`: Invalidates a `kvs-*` session (and `kernveil session revoke` transitions both `SessionStore` and `revocations.json`).
- `key`: Invalidates a signing key (`kvk-*`); `kernveil identity revoke` updates both `keyring.json` and `revocations.json`.
- `fingerprint`: Invalidates any capability referencing a drifted/revoked tool fingerprint (`sha256:...`).

## 2. Fail-Closed Enforcement
- Corrupt, unreadable, duplicate-keyed, or schema-mismatched `revocations.json` returns `true, ErrCorruptState` from `IsRevoked` and blocks every `Approve` and `ClaimSingleUse` call.
- Key, session, approval, capability, and fingerprint revocations are evaluated **synchronously** prior to every dispatch in `internal/authorization.Service`.
