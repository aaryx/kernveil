# Provenance Trust-Root Lifecycle Contract (`M08-007`)

**Component:** `internal/provenance/trustroot.go` (`TrustRootStore`)
**Scope:** Offline initialization, monotonic versioned updates, rotation, retirement, revocation, staleness bounds, corruption refusal, and workload isolation for Sigstore `TrustedRoot` verification material.

## 1. Security Model & Storage Boundary

- **Never Self-Trusting:** Trusted roots MUST NEVER be read from downloaded package archives, `.sigstore.json` bundles, or workspace directories writable by untrusted MCP servers / installers.
- **Directory & File Safety:** `OpenTrustRootStore` verifies via `os.Lstat` that the store directory and `trustroots.json` are non-symlink filesystem objects, acquires exclusive cross-process OS advisory locks (`safefs.LockFile`), writes atomically (`0o600` owner-only perms) via `safefs.WriteAtomicReplace`, and enforces strict duplicate-key/unknown-field JSON decoding (`safefs.DecodeStrictJSON`, bounded at `4 MiB`).
- **Workload Confinement:** On Linux `CONFINED` launches, `TrustRootStore` directories must stay strictly outside workload `WriteRoots` / `ReadRoots`.

## 2. Trust-Root States & Transitions

| State | Active Admissions (`Verify` default) | Historical Forensic Verification (`AllowHistoricalRootID`) | Transition Rules |
|---|---|---|---|
| `ACTIVE` | Allowed while `now <= expires_at_utc` | Allowed | Set on `InitRoot` (`version = 1`) or `UpdateRoot` (`newVersion > activeVersion` + SHA-256 digest verification) |
| `ROTATED` | **Refused** (older superseded root) | Allowed when explicitly named by auditor | Prior `ACTIVE` root automatically transitions to `ROTATED` upon `UpdateRoot` |
| `RETIRED` | **Refused** | Allowed when explicitly named by auditor | Controlled deprecation via `RevokeRoot(..., RootStatusRetired)` |
| `REVOKED` | **Refused** | **Refused** | Immediate fail-closed emergency invalidation via `RevokeRoot(..., RootStatusRevoked)` |

## 3. Anti-Rollback, Staleness & Corruption Handling

- **Rollback Rejection:** `InitRoot` refuses re-initialization once `ActiveVersion > 0`; `UpdateRoot` enforces `version > ActiveVersion`, unique `root_id`, optional pinned `expectedSHA256`, and `sigstore-go` `root.NewTrustedRootFromJSON` structural validation before modifying `trustroots.json`.
- **Staleness Refusal:** Expired active roots (`now.UTC() > expires_at_utc`) fail closed (`ErrTrustRootStale`) during live admission verification. Historical signature auditing must explicitly opt into `AllowHistoricalRootID` rather than relaxing live admission freshness.
- **Corruption & Tampering:** Tampering `trusted_root` JSON bytes breaks the record's bound SHA-256 or strict schema checks (`ErrTrustRootCorrupt`) and refuses all verification until remediated by an administrator.
- **TUF Integration Note:** Operators initialize or update `TrustRootStore` from vetted offline `trusted_root.json` releases (`sigstore/root-signing`, verified via TUF tooling such as `sigstore/sigstore-go` TUF client or out-of-band SHA-256 verification) without embedding custom unreviewed TUF cryptographic primitives inside KERNVEIL.
