# Human Approval State Machine Contract (Mission 04)

## 1. States
| State | Terminal? | Meaning |
|---|---|---|
| `PENDING` | No | Durable approval request awaiting independent human decision |
| `APPROVED` | No | Signed single-use `kvc-*` capability generated and ready for atomic claim |
| `DENIED` | Yes | Explicitly denied by human operator; cannot be approved or claimed |
| `EXPIRED` | Yes | Request TTL elapsed or monotonic clock rollback detected |
| `REVOKED` | Yes | Revoked in `revocations.json`; linked capability automatically revoked |
| `CLAIMED` | Transitional -> Terminal | Single-use OS claim tombstone (`O_CREATE\|O_EXCL`) acquired prior to dispatch |
| `COMPLETED` | Yes | Authorized action completed cleanly |
| `FAILED` | Yes | Authorized action returned non-zero/error outcome |
| `OUTCOME_UNKNOWN` | Yes | Dispatch timeout, pipe write failure, post-claim audit failure, or uncertain outcome |

## 2. Critical Invariants
1. **Non-Self-Approval (`ErrSelfApproval`):** `Approve` rejects `approver == rec.Principal` fail-closed.
2. **Flood Bounding (`DefaultMaxPending = 256`):** `CreateRequest` counts active `PENDING` entries under store lock and rejects new requests with `ErrFloodLimit` when full.
3. **Arg Scrubbing Before Disk Storage:** `CreateRequest` computes salted `ActionDigest` and zeros `ActionSpec.Args` before persisting request JSON; redaction (`Store.Get`, `Store.List`) strips `CapabilityToken`.
4. **No Automatic Replay After `CLAIMED` or `OUTCOME_UNKNOWN`:** Single-use grants never return to `APPROVED`.
5. **Precedence Isolation:** Approval never overrides hard policy `DENY`, invalid artifact digests, drifted MCP schemas, or `CONFINED` sandbox host-context restrictions.
