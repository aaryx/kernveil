# KERNVEIL `v0.8.0-rc.3` Release Authorization Closure Report

Confirms the end-to-end qualification, tag publication, independent asset/provenance/Sigstore verification, cross-platform installation checks, and final repository closure for GitHub Pre-Release **`v0.8.0-rc.3`** against exact `main` revision [`c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`](https://github.com/aaryx/kernveil/commit/c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9).

---

## 1. Publication & Provenance Summary

- **GitHub Pre-Release:** [`v0.8.0-rc.3`](https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.3) (`KERNVEIL v0.8.0-rc.3`, `isPrerelease: true`, `isDraft: false`, `publishedAt: 2026-12-07T07:11:07Z`)
- **Annotated Tag & Target Commit:** `v0.8.0-rc.3` -> [`c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`](https://github.com/aaryx/kernveil/commit/c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9) (`git rev-parse 'v0.8.0-rc.3^{commit}'`)
- **Default Release Metadata PR (`#6`):** [`PR #6`](https://github.com/aaryx/kernveil/pull/6) (`2a128f77` -> merged cleanly via `gh pr merge 6 --merge`, no bypass) updated `internal/buildinfo`, `cmd/kernveil-release`, `install.ps1`, `install.sh`, `release.yml`, `installation.md`, `verify-release.md`, `README.md`, `SECURITY.md`, `CHANGELOG.md`, and [v0.8.0-rc.3-release-notes.md](v0.8.0-rc.3-release-notes.md) to `v0.8.0-rc.3` before tagging. Post-merge `KERNVEIL CI` [`47766318443`](https://github.com/aaryx/kernveil/actions/runs/47766318443) passed `4/4` (`success`).
- **Exact-Revision Non-Publishing Rehearsal:** [`47767640203`](https://github.com/aaryx/kernveil/actions/runs/47767640203) (`workflow_dispatch`, `version=v0.8.0-rc.3`, `publish_mode=rehearsal`) on `c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9` passed all `3/3` jobs (`Verify Source`, dual clean reproducibility + SBOMs + Linux `install.sh`, Cosign OIDC + SLSA attestations, release skipped).
- **Published Tag Release Workflow:** [`47768772304`](https://github.com/aaryx/kernveil/actions/runs/47768772304) (`push` tag `v0.8.0-rc.3`) passed all `3/3` jobs (`Verify Source, Race Suite, Vulns & Skills`, `Reproducible Multi-Platform Build & SBOMs`, `Sign, Attest Provenance & Publish Release`).
- **Pre-Existing Releases & Branch Protections:** [`v0.8.0-rc.2`](https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.2) (`11` assets), `v0.8.0-rc.1`, and `v0.7.0-rc.1` remain completely untouched; rulesets `#28579709` (`protect-main-history`) and `#28849137` (`protect-release-tags`) remained active throughout (`0` bypasses; `v1.0.0` not published).

---

## 2. Published Asset Inventory & Cryptographic Verification (`11` Assets)

Every released asset was downloaded from [`v0.8.0-rc.3`](https://github.com/aaryx/kernveil/releases/tag/v0.8.0-rc.3) and verified locally after publication (`task-8153`, `task-8161`):

| Release Asset | Size (Bytes) | Verified SHA-256 Digest | SLSA (`gh attestation verify`) | Rooted Sigstore (`kernveil provenance verify`) |
|---|---:|---|---|---|
| `SHA256SUMS` | `748` | `7094eccefc46a001129f853939bf73093ab9fafc0cf7f758d8709a8a4d5cca2d` | `PASS` | `PROVENANCE_VERIFIED_TRUSTED_SIGNER` (`SHA256SUMS.sigstore.json`) |
| `SHA256SUMS.sigstore.json` | `10,027` | `3d6c4707714a33ee4d6036e87b4d910b1fb62ad25ebe25fbf46efe2f2fedd0bb` | Bundle for `SHA256SUMS` | — |
| `kernveil_v0.8.0-rc.3_darwin_amd64.tar.gz` | `8,124,703` | `ddaf72925776fdd20d06cbbb7d6234e7d52a03fd6c72f5e90781da9cbed2cc68` | `PASS` | Covered by verified `SHA256SUMS` |
| `kernveil_v0.8.0-rc.3_darwin_arm64.tar.gz` | `7,531,712` | `fdbfe627ea83a766b0e61911500166e9288981d6fa5928dec6a7352545cfa28d` | `PASS` | Covered by verified `SHA256SUMS` |
| `kernveil_v0.8.0-rc.3_linux_amd64.tar.gz` | `7,988,346` | `fd25e495716f15e84bd1ae766f69eedf0b801eab9d76d9e8cd56fb34333d48cd` | `PASS` | Covered by verified `SHA256SUMS` |
| `kernveil_v0.8.0-rc.3_linux_arm64.tar.gz` | `7,186,754` | `3af38dbb27ef962e132a30219dbd9b6e5658a1f5cc506d9ca3fabfbd1a68fe3f` | `PASS` | Covered by verified `SHA256SUMS` |
| `kernveil_v0.8.0-rc.3_windows_amd64.zip` | `8,473,082` | `599da06fa21f17767045c330d0029ce7f859bfc6e917751d491a5cef8596f25b` | `PASS` | Covered by verified `SHA256SUMS` |
| `kernveil_v0.8.0-rc.3_source.sbom.cdx.json` | `999,623` | `93b4c1105e43b2edd994727e219dec23b53c34c4fa4150993200c19019aa60da` | `PASS` | `PROVENANCE_VERIFIED_TRUSTED_SIGNER` (`.cdx.json.sigstore.json`) |
| `kernveil_v0.8.0-rc.3_source.sbom.cdx.json.sigstore.json` | `10,043` | `345ae049563f7eeba5a1b82e49025a67775414db9e4a1d5daea08d9a8632197e` | Bundle for CycloneDX SBOM | — |
| `kernveil_v0.8.0-rc.3_source.sbom.spdx.json` | `1,548,714` | `4bffd1e47b066db063c3b9042b1a08a14658951a7a277da1c85e182613c53d45` | `PASS` | `PROVENANCE_VERIFIED_TRUSTED_SIGNER` (`.spdx.json.sigstore.json`) |
| `kernveil_v0.8.0-rc.3_source.sbom.spdx.json.sigstore.json` | `10,143` | `b88aaf808e34461fc749af298218379b66c88624f772fafacd273c36022e03b6` | Bundle for SPDX SBOM | — |

- `gh attestation verify` enforced `--repo aaryx/kernveil --signer-workflow aaryx/kernveil/.github/workflows/release.yml --source-ref refs/tags/v0.8.0-rc.3 --deny-self-hosted-runners` across all `8` subject files (`SHA256SUMS`, `5` archives, `2` SBOMs).
- `kernveil.exe provenance verify` verified Fulcio SCT, Rekor Tlog, OIDC issuer (`https://token.actions.githubusercontent.com`), GitHub-hosted runner OID extension, SAN (`https://github.com/aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.8.0-rc.3`), and subject SHA-256 digests against the pinned Sigstore public-good trusted root.
- **Standalone `cosign` CLI on local host:** `NOT TESTED ON THIS HOST` (`cosign` binary is not installed on Windows host; `kernveil` rooted Sigstore engine and CI `cosign verify` step inside `release.yml` both passed).

---

## 3. Installer, Binary, `go install`, and Offline Demo Checks

| Verification Check | Platform / Environment | Observed Result |
|---|---|---|
| `scripts/install/install.ps1` (default remote `v0.8.0-rc.3`, `-Uninstall`) | Windows `amd64` (`task-8168`) | `PASS` — authenticated `kernveil_v0.8.0-rc.3_windows_amd64.zip` via `gh attestation verify`, verified SHA-256, `version --json` reported `version: v0.8.0-rc.3`, `commit: c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`, `build_timestamp: 2026-12-07T06:45:31Z`, `doctor --json` healthy (`confined_mode_ready: false`), `-Uninstall` removed binary while preserving state. |
| `examples/demo/demo.ps1` | Windows `amd64` (`task-8168`) | `PASS` (`DEMO COMPLETED SUCCESSFULLY (offline)`). |
| `go install github.com/aaryx/kernveil/cmd/kernveil@v0.8.0-rc.3` | Isolated temp `GOPATH` / `GOMODCACHE` / `GOCACHE` (`go1.27.4`, default `GOPROXY`) (`task-8178`) | `PASS` (`exit 0`, downloaded via Go module proxy, compiled cleanly, `version --json` & `doctor --json` executed). Note: un-`ldflags` `go install` binaries report `DefaultDevVersion` (`v0.8.0-rc.3-dev`, `commit: unknown`), whereas release archive binaries embed exact `v0.8.0-rc.3` metadata. |
| `scripts/install/install.sh` (remote fail-closed, local verified stage, `--uninstall`) | WSL2 `docker-desktop` (`linux/amd64`, kernel `6.6.87.2-microsoft-standard-WSL2`, `task-8184`) | `PASS` — unauthenticated remote install refused fail-closed (`error: failed to retrieve SHA256SUMS`; minimal BusyBox `wget` lacks `--https-only`); staged `--local-dir` with host-verified `linux_amd64` tar + SHA-256 succeeded, `--uninstall` cleanly removed binary while preserving `/root/.kernveil`. |
| Released `linux_amd64` `kernveil` (`version`, `doctor`, `sandbox doctor`) | WSL2 `docker-desktop` (`task-8184`) | `PASS` — `version: v0.8.0-rc.3`, `commit: c2da56a977dbfe2e8b597c305fe44fd9d8c60fc9`, `confined_supported: true`, `landlock_abi: 3`, `seccomp_filter: true`, `no_new_privs: true`, all 6 namespaces `ok: true`, `cgroup_v2: true` (`delegated=true`), `rlimits: true`. |
| `examples/demo/demo.sh` (`KERNVEIL_BIN` = `v0.8.0-rc.3` Linux binary) | WSL2 `docker-desktop` (`task-8184`) | `PASS` (`DEMO COMPLETED SUCCESSFULLY (offline)`). |
| `darwin/amd64`, `darwin/arm64`, bare-metal `linux/amd64`, native `linux/arm64` runtime | Physical host execution | `NOT TESTED` on native hardware (archives cross-built reproducibly and SLSA-attested; bare-metal/macOS hardware tests remain open under Track 3/4/5). |

---

## 4. Workspace Integrity & Final Closure Status

- **Workspace Skills & Central Library:** `scripts/skills/verify.ps1` (`20` skills, `45` files `PASS`), `scripts/skills/test-utilities.ps1` (`32/32 PASS`), and `D:\Project\Skills` (`2,185/2,185` files match baseline, `0` modifications, `skills.lock.json` unmodified).
- **Honest Blockers Remaining for Stable `v1.0.0` GA:** Tracked in [mission-10-handoff.md](mission-10-handoff.md) (independent third-party security/crypto/kernel audit, bare-metal `linux/amd64` AppArmor/SELinux & `linux/arm64` hardware qualification, live interactive MCP client sessions, external pilots, and multi-maintainer `CODEOWNERS` / approving review quorum). `v1.0.0` remains held (`NOT PUBLISHED`).
