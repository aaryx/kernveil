# KERNVEIL Mission 09 — Supply-Chain, Offline Install & Provenance Assurance Report

**Tasks Covered:** `Task 19` (Real `npm` / `pip` Mediation & Negative Journeys), `Task 20` (Rooted Sigstore / PEP 740 / `TrustRootStore` Assurance)  
**Honesty Rule:** Every scenario below names exact tests run in this Mission 09 branch and discloses any environment skips (`TestBuildSpec_StrictOfflineAndNoSymlinkSwap` unprivileged Windows symlink privilege; native Linux `pip3`/`npm` confined execution covered on CI `ubuntu-latest`).

---

## 1. Real Package-Manager & Supply-Chain Policy Matrix (`Task 19`)

Verified under `-race -count=1` across `./internal/installer`, `./internal/supplypolicy`, `./internal/registry`, `./internal/artifact`, `./internal/netguard`, and `./internal/vuln`:

| Journey / Failure Mode | Executed Binary / Harness | Observed Behavior & Enforcement Point | Result |
|---|---|---|---|
| **Real `npm ci` offline + `--ignore-scripts`** | Compiled Windows `npm` (`11.11.0`, `TestRealNPMInstall_OfflineAndIgnoreScripts`) | Installed synthetic tarball from `OfflineNPMCacheDir` cleanly (`Installed: true`, `Verified: true`); `preinstall` canary file `PWNED_BY_SCRIPT` was **never created**; audit chain valid. (Confined Linux path gated in `.github/workflows/ci.yml` `ubuntu-latest`.) | **`PASS`** |
| **Real `pip install` offline wheel (`--require-hashes`, `--no-index`, `--only-binary=:all:`)** | Compiled Windows `pip` (`26.2.1`, `TestRealPipInstall_VerifiedOfflineWheel`) | Installed offline `.whl` from `OfflineWheelDir` cleanly into isolated `PipTargetDir`; audit chain valid. | **`PASS`** |
| **Tampered stored wheel / tarball bytes** | `TestMission09_SupplyChainFailureJourneysFailClosedBeforeExec` | Overwriting stored `.whl` bytes in content-addressed store aborted `Mediator.Apply` with `INSTALL_DENIED_ARTIFACT` before `pip` was ever launched. | **`PASS`** |
| **Modified lockfile / requirements digest** | `TestMission09_SupplyChainFailureJourneysFailClosedBeforeExec`, `TestMediatorRejectsChangedInstallInput` | Altering `package-lock.json` after plan issuance failed closed pre-dispatch (`Dispatched: false`, `calls: 0`). | **`PASS`** |
| **Missing artifact in local store** | `TestMediatorRequiresAuditAndVerifiedArtifacts`, `TestMediatorDenialMatrixNeverDispatches` | Absent artifact/store failed closed before executor dispatch. | **`PASS`** |
| **Disallowed package / dependency denylist / lifecycle scripts** | `TestMediatorApply_EnforcesRequireProvenanceAndDenylistFailClosed`, `TestMediatorPipArgumentsAndScriptPolicy` | `EvaluatePlanMeta` blocked explicitly denied packages, incomplete graphs, missing provenance, and `HasInstallScript` when prohibited. | **`PASS`** |
| **Private-scope dependency confusion** | `TestRegistry_SecurityBoundariesAndBounds`, `TestPyPIAndNPMClients_CompleteEdgeCasesAndFailures` | Reserved `@scope` / private package returning `404`/`5xx` from private registry denied immediately without public registry fallback. | **`PASS`** |
| **Cross-origin tarball redirect / SSRF** | `TestFetcherRestrictsTransportAndHosts`, `TestValidateIP_IANA2024IPv6ZoneAndDNSRebinding` | Blocked cross-origin redirects, untrusted tarball hosts, `Proxy: nil`, `TLS >= 1.2`, IPv4/IPv6 special ranges, `%zone` literals, and DNS rebinding. | **`PASS`** |
| **Approval / single-use gating** | `TestInstaller_RequireApprovalSingleUseAndTechnicalGatesNeverBypassed` | Missing/expired/tampered approval tokens failed closed; technical policy denials always overrode valid human approval. | **`PASS`** |
| **Vulnerability refusal vs unavailable provider** | `TestMission09_SupplyChainFailureJourneysFailClosedBeforeExec`, `TestVuln_M081_OSVMalformedAndTruncatedBodyErrors` | `StatusFound` / `StatusUnavailable` (`PROVIDER_UNAVAILABLE`) with `RequireProvider: true` failed closed (`INSTALL_DENIED_POLICY`). | **`PASS`** |
| **Symlinked input file inside `TargetDir`** | `TestBuildSpec_StrictOfflineAndNoSymlinkSwap` | Enforced on Linux (`verify-linux.ps1` + CI `ubuntu-latest`); **`SKIP` on unprivileged Windows** without `CreateSymbolicLinkW` privilege. | **`PASS (Linux CI)` / `SKIP (Win unpriv)`** |

---

## 2. Rooted Sigstore, PEP 740 & `TrustRootStore` Assurance (`Task 20`)

Verified in `internal/provenance` (`-race`, `2.751s`):
- **Real Rooted Sigstore Verification (`TestSigstoreRootedRealBundleVerificationAndNegativeMatrix`):** Real `v0.7.0-rc.1_SHA256SUMS.sigstore.json` verified offline against pinned `sigstore_public_good_trusted_root.json` (Fulcio SCT + Rekor Tlog + OIDC issuer + workflow SAN + source repository + SHA-256 subject digest).
- **Tamper & Spoofing Rejections:** Wrong artifact digest, wrong OIDC issuer, wrong SAN (`StatusUntrustedSigner`), wrong source repo/workflow (`StatusPolicyMismatch`), and non-`github-hosted` runner claim all fail closed.
- **PEP 740 Fail-Closed (`TestPEP740_RejectsUnsignedOuterPublisherRepoSpoofing`, `TestProvenance_M081_SigstoreFailClosedAndPEP740Edges`):** Missing `verification_material` or unsigned outer publisher/repo metadata returns `StatusMalformed` / `StatusUnsupported` with zero insecure fallback.
- **TrustRootStore Custody & Mission 09 Concurrency Fix (`TestTrustRootLifecycleRotationRollbackStalenessAndRevocation`, `TestTrustRootStore_AuthorizedSignedUpdatesAndAtomicRevoke`, `TestMission09_D09_04_TrustRootStoreConcurrencyAndDefensiveCopy`):** Enforces `Ed25519ctx` (`TrustRootUpdateContext`) updater signatures, monotonic version rollback rejection, atomic `RevokeRoot`, active vs `AllowHistoricalRootID` separation, RWMutex thread-safety, and deep-copied `Document().Records`.
