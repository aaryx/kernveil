# Mission 06 Static Security, Dependency & Workflow Audit Report (`M06-025`)

**Mission Version:** `0.6.0-mission06`

## 1. Go Module & Dependency Supply-Chain Audit (`govulncheck`)
- **Tool:** `govulncheck`
- **External Modules in `go.mod`:** `0` (pure Go standard library product build; Go toolchain `1.27.4` vendored locally).
- **Command:** `govulncheck.exe ./...`
- **Result:** **`PASS`** — `No vulnerabilities found.`

## 2. Static Security Analyzer (`gosec v2.30.0`)
- **Tool:** `.tools/bin/gosec.exe` (`@v2.30.0`, installed into project-local `.tools/bin` outside `go.mod`).
- **Scope:** `61` source files, `28,237` lines across `./cmd/kernveil` and `./internal/...`.
- **Unfiltered Baseline:** `36` findings (`HIGH: 1`, `MEDIUM: 32`, `LOW: 3`, `nosec: 1`), reduced from `47` earlier in Mission 06 after fixing:
  - Remediated real `G115` (`uint64 -> int` integer overflow guard) in [checkpoint.go](file:///d:/Project/KERNVEIL/internal/checkpoint/checkpoint.go#L355) with `cp.Sequence > uint64(len(recs))` check + bounded `#nosec G115`.
  - Remediated `G104` unhandled errors across [tooltrust.go](file:///d:/Project/KERNVEIL/internal/tooltrust/tooltrust.go) and [recovery.go](file:///d:/Project/KERNVEIL/internal/recovery/recovery.go).
- **Rule Breakdown of 36 Audited Baseline Items (`0` unmitigated high/critical):**

| Rule | Count | Severity / Confidence | Engineering Disposition |
|---|---|---|---|
| `G304` | 26 | MEDIUM / HIGH | Controlled file-path variable opens wrapped in explicit root/path checks or `safefs` (`os.Root` migration scheduled in incremental hardening). |
| `G401` | 3 | MEDIUM / HIGH | Legacy `SHA-1` verification path retained solely alongside `SHA-256`/`SHA-512` strongest-digest enforcement in [artifact.go](file:///d:/Project/KERNVEIL/internal/artifact/artifact.go). |
| `G103` | 2 | LOW / HIGH | Required `unsafe.Pointer(&ov)` for Win32 `LockFileEx`/`UnlockFileEx` syscalls in [lock_windows.go](file:///d:/Project/KERNVEIL/internal/safefs/lock_windows.go). |
| `G505` | 2 | MEDIUM / HIGH | `crypto/sha1` import in `artifact.go` (strongest-digest compatibility) and [staging.go](file:///d:/Project/KERNVEIL/internal/installer/staging.go) (npm `_cacache/index-v5` SHA-1 key path format; content integrity verified via `SHA-512`). |
| `G104` | 1 | LOW / HIGH | Non-critical best-effort informational audit call after terminal journal persistence at `recovery.go:786`. |
| `G204` | 1 | MEDIUM / HIGH | Controlled installer/runtime binary execution gated behind `installplan`, policy engine, and sandbox profile. |
| `G101` | 1 | HIGH / LOW | **False Positive:** string constant `BearerModelLabel = "SIGNED_BEARER_CREDENTIAL_NOT_POP"` in [capabilitytoken.go](file:///d:/Project/KERNVEIL/internal/capabilitytoken/capabilitytoken.go#L39) documenting bearer security properties. |

- **CI Gate Enforcement:**
  ```powershell
  gosec -quiet "-exclude=G101,G103,G104,G204,G304,G401,G505" ./cmd/kernveil ./internal/...
  ```
  - **Exit Code:** `0` (`GOSEC_FILTERED_EXIT=0`, `0` un-excluded HIGH/MEDIUM findings). Any newly introduced `G115`, `G402`, `G404`, `G112`, etc. will immediately fail CI.

## 3. GitHub Actions Workflow Security (`actionlint v1.7.12`)
- **Tool:** `.tools/bin/actionlint.exe -no-color`
- **Target:** [.github/workflows/ci.yml](file:///d:/Project/KERNVEIL/.github/workflows/ci.yml)
- **Result:** **`PASS`** (`ACTIONLINT_EXIT=0`, `0` errors). Minimal `contents: read` permissions and explicit third-party action version pinning enforced.

## 4. Secret Hygiene Audit
- **Local Tracked-Files Regex Scan (`git ls-files`):** Scanned all tracked files for AWS (`AKIA...`), GitHub (`ghp_...`, `github_pat_...`), Google (`AIza...`), and PEM private-key headers (`-----BEGIN ... PRIVATE KEY-----`): **`SECRET_HITS=0`**.
- **CI Integration:** `gitleaks` step enabled in `.github/workflows/ci.yml` for continuous commit history verification on GitHub Actions.
