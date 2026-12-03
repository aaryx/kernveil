# Real `npm` Execution & Offline Cache Staging Evidence (Mission 06)

**Mission:** 06 (M06-018 / M06-019 Offline NPM Hardening & Script Neutralization)  
**Real Upstream `npm` Execution (Windows `OSRunner`):** `PASS` (`TestRealNPMInstall_OfflineAndIgnoreScripts` with `npm 11.11.0` / `Node v24.14.1`)  
**Real Confined `npm` Execution (Linux Kernel Sandbox):** Implemented in `TestRealNPMInstall_OfflineAndIgnoreScripts` (`sandbox.NewStrictOffline` + `CLONE_NEWNET` + Landlock + seccomp); executed automatically on GitHub Actions `ubuntu-latest` CI runner (`docker-desktop` WSL2 lacks native Linux `npm`).

---

## 1. Enforced Offline & Anti-Script `npm` Controls (`internal/installer`)

- **Command Derivation (`BuildSpecWithOptions`):** Eliminated soft `--prefer-offline` (`D-06-02`) and strictly enforces:
  `npm ci --no-audit --no-fund --offline [--cache <verifiedCacheDir>] [--ignore-scripts]`
- **Verified `_cacache` Staging (`StageNPMOfflineCache`):**
  - Opens every artifact via `artifact.Store.OpenVerified` (re-verifying SHA-512/SHA-256 digests on read).
  - Writes content-addressed blobs under `_cacache/content-v2/sha512/<aa>/<bb>/<rest>` and writes exact `index-v5` SHA-1 checksummed index records keyed to both `pacote:tarball:<url>` and `make-fetch-happen:request-cache:<url>` using exact `sha512-<base64>` SRI integrity.

## 2. Observed Real `npm` & Lifecycle-Script Sentinel Proof

- `TestRealNPMInstall_OfflineAndIgnoreScripts`: Built real tarball `kvbenign-1.0.0.tgz` containing both `"preinstall"` and `"postinstall"` canary hooks designed to create `PWNED_BY_SCRIPT` inside the workspace.
- Verified:
  1. `npm 11.11.0` resolved purely from staged `_cacache` under `--offline --cache ... --no-audit --no-fund --ignore-scripts` (`added 1 package`).
  2. `node_modules/kvbenign/index.js` installed and verified by `PostVerify`.
  3. `PWNED_BY_SCRIPT` was **NOT** created (proving lifecycle scripts remained blocked).
  4. Audit chain verified intact after completion.
