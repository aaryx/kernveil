# Mission 09.1 Live Repository & Security Baseline (`Task 02`)

**Verification Timestamp:** `2026-12-06T11:50+05:30` (`2026-12-06T06:20Z`)  
**Repository:** `https://github.com/aaryx/kernveil` (`origin: https://github.com/aaryx/kernveil.git`)  
**Authenticated CLI Account:** `aaryx` (keyring, active `true`, scopes: `gist, read:org, repo, workflow`)  
**Repository-Local Git Identity:** `user.name=aaryx`, `user.email=aaryansingh24082005@gmail.com`

---

## 1. Branch, Tag, PR & Ruleset State

| Check | Observed Baseline Value | Verification Result |
|---|---|---|
| **Local `main` HEAD** | `234ed1c` (`docs(m081): record live v0.8.0-rc.2 publication and active tag/branch governance`) | **VERIFIED** |
| **Feature Branch & HEAD** | `feature/mission-09-production-qualification` at `2217a757637463aaddbc0326e7cc4baa5c85bed2` (`origin` synchronized) | **VERIFIED** |
| **Working Tree (`git status -s`)** | Clean working tree (`0` uncommitted or untracked non-ignored changes) | **VERIFIED** |
| **Published Tags** | `v0.7.0-rc.1`, `v0.8.0-rc.1`, `v0.8.0-rc.2` (release assets intact) | **VERIFIED** |
| **PR #3 (`feature/...` -> `main`)** | `OPEN`, `MERGEABLE`, `mergeStateStatus: CLEAN`, `0` unresolved review comments | **VERIFIED** |
| **PR #3 Remote `KERNVEIL CI` (`47615035965`)** | 4/4 `COMPLETED / SUCCESS`: Linux Build/Test/Fuzz/Vuln (`9m34s`), Linux Kernel Confinement (`1m32s`), Windows `-race` (`3m52s`), Skill Manifest (`9s`) | **PASS** |
| **Ruleset `protect-main-history` (`#28579709`)** | Active on `refs/heads/main`: `deletion`, `non_fast_forward`, `pull_request` (`required_approving_review_count=0`, `require_extra_approval_for_unattributed_changes=true`, `allowed_merge_methods=["merge","squash","rebase"]`), `required_status_checks` (strict, 4 checks), `bypass_actors=[]`, `current_user_can_bypass="never"` | **VERIFIED** |
| **Ruleset `protect-release-tags` (`#28849137`)** | Active on `refs/tags/v*`: `deletion`, `non_fast_forward`, `update`, `bypass_actors=[]`, `current_user_can_bypass="never"` | **VERIFIED** |

---

## 2. Skill Manifest, Utilities & Central Skills Library Baseline

| Check | Observed Value | Outcome |
|---|---|---|
| `scripts/skills/verify.ps1` | `20` workspace skills, `45` locked files, zero link/traversal/frontmatter defects (`runtime_discovery: SEPARATE_CHECK_REQUIRED`) | **PASS** |
| `scripts/skills/test-utilities.ps1` | `32 / 32 PASS`, `0` failed | **PASS** |
| `D:\Project\Skills` vs `docs/skills/central-library-baseline.json` | `2,185` expected / `2,185` actual / `0` missing / `0` extra / `0` SHA-256 mismatches | **PASS** |
