# ADR-0006: Durable Append-Only Hash-Chained Audit Persistence

**Status:** Accepted (Mission 00)

## Context
Mission 00 requires durable pre-dispatch audit persistence (`fsync` before upstream dispatch), concurrent writer safety, secret redaction, crash recovery, and tamper-evident integrity verification. Candidates: SQLite (`mattn/go-sqlite3` CGO or `modernc.org/sqlite` pure Go) vs durable append-only hash-chained JSONL journal.

## Decision
Implement a **durable append-only hash-chained JSONL journal (`internal/audit`)** using canonical deterministic JSON record encoding + `SHA-256("kernveil-audit-v1\x00" || ...)` chaining + `File.Sync()` per mandatory record.

## Alternatives Considered
- `mattn/go-sqlite3`: requires CGO (`gcc` absent on host) and C dependency surface.
- `modernc.org/sqlite`: large transpiled pure-Go dependency tree deferred unless relational querying is needed in Mission 05.

## Consequences
- Zero CGO, zero external dependencies, explicit `AUTHORIZED_PRE_DISPATCH` / `DISPATCHED` / `SUCCEEDED` / `FAILED` / `UNKNOWN` states, and trivial independent verification (`audit verify`).
- Explicit limitation documented: without external checkpoints (Mission 05), local hash chains cannot detect tail truncation or full rewrite by a local administrator.
