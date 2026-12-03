# Real `pip` Execution & Offline Staging Evidence (Mission 06)

**Mission:** 06 (M06-017 / M06-019 Offline Pip Hardening & Execution Evidence)  
**Real Upstream `pip` Execution (Windows `OSRunner`):** `PASS` (`TestRealPipInstall_VerifiedOfflineWheel` with `pip 26.2.1` / `Python 3.14.3`)  
**Real Confined `pip` Execution (Linux Kernel Sandbox):** Implemented in `TestRealPipInstall_VerifiedOfflineWheel` (`sandbox.NewStrictOffline` + Landlock ABI 3 + namespaces + seccomp); executed automatically on GitHub Actions `ubuntu-latest` CI runner (`docker-desktop` WSL2 lacks Python/`pip`, explicitly documented).

---

## 1. Enforced Offline `pip` Controls (`internal/installer`)

- **Command Derivation (`BuildSpecWithOptions`):** Strictly generates non-shell argv:
  `pip install --requirement <input> --require-hashes --no-deps --no-index --only-binary=:all: --no-input --disable-pip-version-check --no-color --find-links <wheelhouse> --target <siteDir>`
- **Verified Staging (`StagePipWheelhouse`):**
  - Refuses path traversal filenames and non-`.whl` sdists.
  - Opens each artifact through `artifact.Store.OpenVerified` (re-hashing bytes before copying `0600` to `<stageDir>/wheelhouse`).
- **Workspace Target Containment:** `--target` must resolve strictly inside `plan.TargetDir`.
- **CLI Support:** `kernveil install apply --wheelhouse <dir> --pip-target <dir>` wired into both `--dry-run` and live mediated execution.

## 2. Observed Real `pip` Verification Run

- `TestRealPipInstall_VerifiedOfflineWheel`: Constructed synthetic wheel `kvbenign-1.0.0-py3-none-any.whl`, stored SHA-256 verified blob, created signed `installplan.Plan`, staged via `StagePipWheelhouse`, mediated via `installer.Mediator.Apply` with `PostVerify` confirming `kvbenign/__init__.py` materialized inside `site-packages` with exit code `0`, valid hash-chained audit journal (`AuditSequence: 3`), and zero index network calls (`--no-index`).
