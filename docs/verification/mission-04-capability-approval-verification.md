# Mission 04 Scoped Capability & Human Approval Verification Report

**Verified Packages:** `internal/capabilitytoken`, `internal/approval`, `internal/gateway`, `internal/installer`, `internal/runtimeexec`, `internal/cli`

## Verified Results (`go test -race -count=1`)
1. **Scoped Capabilities (`internal/capabilitytoken`):**
   - `TestCapability_IssueVerifyScopeDomainsAndPropertyInvariants`, `TestIssueWithDigestPreservesSaltedDigestAcrossScrubbedArgs`, and `TestCapabilityAllDomainsEncodeVerifyErrors` (PASS): confirms cross-domain, cross-session, cross-audience, policy-digest-changed, nbf/expired, and duplicate-key rejections, plus canonical salted `ActionDigest` verification across scrubbed durable `Args` and key-revocation invalidation (`ErrSignatureInvalid`).
2. **Durable Approval Workflow (`internal/approval`):**
   - `TestApprovalLifecycleApproveClaimAndOutcome`, `TestApprovalQueueFloodDenyRevokeExpiryAndClockRollback`, `TestApprovalStoreListingRevocationKindsAndErrors` (PASS): confirms non-self-approval (`ErrSelfApproval`), bounded pending queue (`ErrFloodLimit`), argument scrubbing in `requests/*.json`, redacted `Store.Get`/`List`, `Deny`, `RevokeTarget` (`approval`, `capability`, `session`, `key`, `fingerprint`), clock-rollback guard (`ErrClockRollback`), corrupt `revocations.json` fail-closed, and `OUTCOME_UNKNOWN` non-replayability.
3. **Gateway, Installer, RuntimeExec & CLI Integrations:**
   - `TestGateway_ApprovalLifecycleReplayTamperRevokeAndDeny` (`internal/gateway` PASS): confirms unapproved `REQUIRE_APPROVAL` returns `-32003` with `approval_id`, `PENDING` refuses upstream call, arg tamper rejects cleanly without burning approval, `DENY` overrides approved grants, valid single-use `_meta.kernveil` execution succeeds once and strips `_meta.kernveil` from upstream RPCs, replay returns `APPROVAL_ALREADY_CONSUMED`, revoked approval fails closed, and closed audit journal aborts dispatch before upstream.
   - `TestInstaller_RequireApprovalSingleUseAndTechnicalGatesNeverBypassed` (`internal/installer` PASS): confirms approval never bypasses tampered `package-lock.json` (`CodeInputChanged`), executes once when valid, and denies replay (`APPROVAL_ALREADY_CONSUMED`).
   - `TestConfinedSpecProtectsIdentityAndApprovalStoresInHostContext` & `TestConfinedExecAuthorizationRequiresExactProfileDigest` (`internal/runtimeexec` PASS): confirms HostContext protection of identity/approval stores and fail-closed confined authorization gating.
   - `TestCLI_IdentityCapabilityApprovalSessionAndVersion` (`internal/cli` PASS): end-to-end `version` (`0.4.0-mission04`), `identity`, `session`, `approval`, `capability`, and `policy explain` subprocess flows.
