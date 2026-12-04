# Upgrades, State Continuity & Rollback Operations

## 1. Preserving Security State Across Binary Upgrades

KERNVEIL stores local state cleanly in versioned files (`schema_version`):
- `kernveil.json` (`CurrentSchemaVersion = 1`)
- `.kernveil/audit.jsonl` (hash-chained JSONL records, `RecordSchemaVersion = 4` backward-compatible with `LegacySchemaVersion = 1`)
- `.kernveil/identity/` (Ed25519ctx keyrings + session records)
- `.kernveil/approvals/` (dual-control approval queue + claim tombstones + revocation lists)
- `.kernveil/snapshots/` & `.kernveil/recovery/` (content-addressed snapshots and recovery plans)
- `tooltrust.json` (`StoreSchemaVersion = 1`)

Upgrading or reinstalling binaries with `install.sh` / `install.ps1` **never deletes or mutates state files**. Existing audit journals, keys, checkpoints, and tool trust records remain verifiable immediately after binary replacement.

## 2. Explicit Fail-Closed Schema Handling

If an operator attempts to run an older binary against a future unrecognized schema version, `config`, `checkpoint`, `tooltrust`, and `identity` parsers return an explicit schema-version error (`ExitUsageOrConfig = 2` / `ExitIntegrityFailed = 4`) instead of silently ignoring unknown fields.

## 3. Binary Rollback vs Workspace Recovery

- **Binary rollback:** Re-run `install.sh --version <prior-tag>` (or replace the single `kernveil` executable cleanly after verifying `SHA256SUMS`).
- **Workspace file recovery:** Use content-addressed snapshots via `kernveil snapshot create` and conflict-aware single-use approved recovery (`kernveil recovery plan` -> human approval -> `kernveil recovery apply`). Remember: external host side-effects (remote HTTP requests or processes outside workspace roots) are not universally reversible (`ADR-0019`).
