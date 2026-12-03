# Replay Prevention Contract (Mission 04)

## 1. Single-Use Linearization Point
Replay protection is enforced at the OS filesystem level in `approval.Store.ClaimSingleUse`:
1. Acquire exclusive store lock (`.approval.lock`) and verify monotonic clock floor, revocation ledger, request state (`APPROVED`), Ed25519ctx signature, and exact recomputed `ActionDigest` BEFORE touching claim tombstones. (So drifted args or unauthorized callers cannot burn an unused valid approval!)
2. Execute OS-atomic claim tombstone creation:
   `os.OpenFile(claims/<capability_id>.claim, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)`
   On both Linux and Windows, at most **one** goroutine or OS process succeeds; every concurrent or subsequent contender observes `os.ErrExist` and returns `approval.ErrAlreadyConsumed` (`APPROVAL_ALREADY_CONSUMED`).
3. Persist `CLAIMED` request state and commit mandatory Schema v3 `audit.Journal` record (`CAPABILITY_CLAIMED`) BEFORE upstream dispatch/execution.

## 2. Temporal & Clock-Rollback Protection
- `Identity` (`clock-floor.json`) and `Approval` (`clock-floor.json`) persist the high-water timestamp `last_observed_utc`.
- Wall clock regression exceeding 5s fails closed (`ErrSessionClockRollback` / `ErrClockRollback`), preventing resurrection of expired sessions or capabilities by clock skew.

## 3. Verified Concurrency & Multi-Process Evidence
- 32-goroutine race test (`TestApprovalGoroutineContentionOnceOnly`) -> exact 1 winner, 31 `ErrAlreadyConsumed`.
- 10-process concurrent OS test (`TestClaimSingleUseCrossProcessOnceOnly`) -> exact 1 exit `0` winner, 9 exit `10` (`ALREADY_CONSUMED`).
