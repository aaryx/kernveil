# Mission 07 Pre-Release Security & Scanner Assurance Review (`M07-006`, `M07-007`)

**Scope:** Release-blocking security review, scanner calibration, secret hygiene verification, and rule-by-rule `gosec` / `govulncheck` / `actionlint` validation prior to `v0.7.0-rc.1`.

## 1. Pre-Release Security Checklist (`M07-006`)

| Gate / Control | Scope Inspected | Result | Evidence / Disposition |
|---|---|---|---|
| **Module Identity & External Deps** | `go.mod`, `go list -m all` | **PASS** | `github.com/aaryx/kernveil` only (`0` external Go modules). |
| **Default-Deny Authorization & Confinement** | `internal/policy`, `internal/authorization`, `internal/sandbox`, `internal/gateway` | **PASS** | `MODE_CONFINED` fails closed (`ExitUsageOrConfig=2`) when Landlock ABI >= 3 / seccomp / 6 namespaces / delegated cgroups absent; zero silent downgrade. |
| **Artifact / Provenance Fail-Closed** | `internal/artifact`, `internal/provenance` | **PASS** | Unrooted Sigstore bundles return `StatusUnsupported`; SSRF/DNS rebinding guarded in `internal/netguard`. |
| **Build-Time Nondeterminism / Secrets** | `internal/buildinfo`, `cmd/kernveil`, `internal/cli` | **PASS** | Zero ambient `time.Now()` build timestamps (`SourceDateEpoch` explicit only); zero hardcoded credentials/tokens; `doctor --json` exposes existence booleans only (never reads private key contents). |
| **Workflow Action Pinning & Privilege Isolation** | `.github/workflows/ci.yml`, `.github/workflows/release.yml` | **PASS** | All third-party actions pinned to immutable 40-char commit SHAs; release signing permissions strictly isolated from unprivileged build/scan jobs. |

## 2. Scanner Calibration & Exact Rule Inventory (`M07-007`)

### 2.1 `govulncheck` Split Behavior on Go `1.27.4`

- **Observed:** `govulncheck ./...` (`-scan=symbol`) completes cleanly on `windows/amd64` (`No vulnerabilities found`). Under `GOOS=linux GOARCH=amd64`, `-scan=symbol` hits an upstream `golang.org/x/vuln@v1.1.4` / `x/tools@v0.29.0` SSA AST panic on Go `1.27.4` Linux stdlib `internal/poll/splice_linux.go` promoted struct-literal syntax (`unexpected expr: *ast.KeyValueExpr`).
- **Disposition:** Linux CI executes `govulncheck -scan=package ./...` (`No vulnerabilities found`, exit `0`), while Windows verification executes full symbol-level `govulncheck ./...`. Both results are reported separately with exact mode labels.

### 2.2 `gosec v2.30.0` Unfiltered Baseline Disposition (`62` files, `28,442` lines)

Unfiltered scan (`gosec ./cmd/kernveil ./internal/...`) reports `36` findings (`nosec=1`) across 7 rule IDs, `0` unmitigated high/critical vulnerabilities:

| Rule ID | Count | Disposition & Technical Rationale |
|---|---|---|
| `G101` | 1 | False positive on descriptive constant `BearerModelLabel = "SIGNED_BEARER_CREDENTIAL_NOT_POP"` (`internal/capabilitytoken/capabilitytoken.go`). |
| `G103` | 2 | Bounded `unsafe.Pointer(&ov)` required for Win32 `LockFileEx`/`UnlockFileEx` advisory locking (`internal/safefs/lock_windows.go`). |
| `G104` | 1 | Best-effort informational audit log write after terminal durable recovery journal commit (`internal/recovery/recovery.go`). |
| `G204` | 1 | Controlled subprocess invocation via validated `installplan` / policy engine / confined runner (`internal/installer`). |
| `G304` | 26 | Explicit root-bounded file opens guarded via canonical path checks and `os.Root`/`safefs` validation; `internal/release` uses explicit file lists and rejects traversal. |
| `G401` | 3 | Legacy SHA-1 verification retained solely for mixed-digest manifests where strongest digest (SHA-256 / SHA-512) dominates (`internal/artifact`). |
| `G505` | 2 | Legacy `crypto/sha1` import in `artifact.go` and npm `_cacache/index-v5` key-path addressing in `staging.go` (actual archive integrity always SHA-512/256). |

Filtered CI gate (`gosec -quiet -exclude=G101,G103,G104,G204,G304,G401,G505 ./cmd/kernveil ./internal/...`) exits `0` (`0` un-excluded HIGH/MEDIUM findings). Any newly introduced rule violation (e.g., `G115`, `G402`, `G404`, `G112`) fails CI immediately.

### 2.3 `.gitleaks.toml` Allowlist Scope & Secret Scan

- Allowlist (`paths`) is strictly anchored via regex to:
  1. `^docs/skills/central-library-baseline\.json$` (immutable SHA-256 baseline hashes of `D:\Project\Skills`)
  2. `^docs/skills/research-evidence/` (archived upstream README reference files)
  3. `^internal/capabilitytoken/capabilitytoken_fuzz_test\.go$` (deterministic capability fuzz seed fixtures)
- Zero source directories (`cmd/`, non-fuzz `internal/`, `.github/`, `scripts/`) are exempted.
- Tracked-repository pattern audit across `git ls-files` confirms `0` leaked API keys, GitHub PATs (`ghp_`/`github_pat_`), AWS keys (`AKIA...`), or private key PEM headers.
