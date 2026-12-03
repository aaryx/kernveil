# Mission 04 Concurrency, Race, & Cross-Process Replay Prevention Report

**Test Targets:** `internal/approval`, `internal/gateway`, `internal/authorization`

## Race & Contention Results (`-race -count=1`)
1. **32-Goroutine Single-Use Claim Race (`TestApprovalGoroutineContentionOnceOnly` — PASS):**
   - Spawned `32` concurrent goroutines synchronized behind a shared barrier claiming the same `APPROVED` single-use capability token via `Store.ClaimSingleUse`.
   - Observed result: exact `1` winner, `31` `approval.ErrAlreadyConsumed` failures, `0` unexpected errors, `0` race detector reports.
2. **Real OS Multi-Process Claim Contention (`TestClaimSingleUseCrossProcessOnceOnly` — PASS):**
   - Spawned `10` independent OS child processes (`TestApprovalClaimHelperProcess`) synchronized behind a start barrier against one shared filesystem store on Windows NTFS (`.approval.lock` contention + OS-atomic `os.OpenFile(O_CREATE|O_EXCL|O_WRONLY)` claim tombstone).
   - Observed result: exact `1` child process exited `0` (`CLAIMED`), `9` exited `10` (`ALREADY_CONSUMED`), `0` errors or duplicate claims.
   - Linux execution of `TestClaimSingleUseCrossProcessOnceOnly` is likewise gated in `scripts/dev/verify-linux.ps1` and `.github/workflows/ci.yml`.
3. **Uncertain Outcome Non-Replay (`TestAuthorizeActionFullLifecycleAndAuditFailureAbort` & `TestGateway_ApprovalLifecycleReplayTamperRevokeAndDeny` — PASS):**
   - Aborted pre-dispatch audit writes immediately mark the claimed request `OUTCOME_UNKNOWN` and fail dispatch closed; subsequent claims fail closed with `APPROVAL_ALREADY_CONSUMED`.
