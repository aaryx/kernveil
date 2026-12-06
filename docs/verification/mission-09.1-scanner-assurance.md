# Mission 09.1 Security Scanner & Dependency Reconciliation (`Task 06`)

**Evaluated Revision:** Merged `main` (`8230af0`) + remote `KERNVEIL CI` run [`47617489112`](https://github.com/aaryx/kernveil/actions/runs/47617489112).  
**Core Rule Enforced:** Zero genuine findings hidden by silent exclusions; exact CI exclusions and unexcluded `gosec` hits on **both** `windows/amd64` and `GOOS=linux GOARCH=amd64` are itemized below.

---

## 1. Executed Scanner Ledger

| Check / Tool | Environment | Exit / Status | Scope & Notes |
|---|---|---|---|
| `go mod verify` | Local Win `.tools\go` (`1.27.4`) | **PASS (`0`)** | `all modules verified` (`68` external compiled modules under `./cmd/kernveil`) |
| `go vet ./...` | Local Win + CI Linux/Win | **PASS (`0`)** | `0` warnings across all packages |
| `actionlint v1.7.12 -no-color` | Local Win + CI Linux | **PASS (`0`)** | `0` workflow syntax/expression issues across `.github/workflows/{ci,release}.yml` |
| `govulncheck v1.10.0 -scan=symbol ./...` | Local Win & `GOOS=linux GOARCH=amd64` + CI Linux | **PASS (`0`)** | `No vulnerabilities found.` across stdlib & reachable dependencies |
| `gosec v2.30.0` (CI flags `-exclude=G101,G103,G204,G304,G401,G505`) | Local Win + CI Linux | **PASS (`0`)** | `G104` unhandled-error rule **enabled** (`0` issues on Win & Linux) |
| `gosec v2.30.0` (unexcluded `-fmt=json`) | Local Win & `GOOS=linux GOARCH=amd64` | **Triaged (`35` Win / `44` Linux)** | Exact line-by-line classification in Section 2 |
| `gitleaks` (`v3.0.0` action) | Remote CI `ubuntu-latest` (`47617489112`) | **PASS (`success`)** | Not installed locally; [.gitleaks.toml](file:///d:/Project/KERNVEIL/.gitleaks.toml) allowlists only baseline/research SHA-256 docs & 2 synthetic test fixtures |
| `osv-scanner` / `scorecard` CLI | Local Host | **NOT INSTALLED LOCALLY** | Compiled deps covered locally by `govulncheck -scan=symbol`; CycloneDX/SPDX inventory verified via [dependency-assurance.md](file:///d:/Project/KERNVEIL/docs/security/external-review/dependency-assurance.md) |

---

## 2. Unexcluded `gosec` Finding Reconciliation (`35` Windows / `44` Linux)

Note on terminology reconciliation: Mission 09 summarized `gosec` CI execution cleanly as `0` findings while running unexcluded baseline inventory (`35` Win items); on `GOOS=linux GOARCH=amd64`, unexcluded `gosec` emits **`44`** items (`35` portable + `9` Linux-only kernel/cgroup helpers).

| Rule ID | Win / Linux Count | File Locations Inspected | Technical Rationale (Why Excluded in CI Profile / Not Suppressed Silently) |
|---|---:|---|---|
| **G104** | `0 / 0` | All `./cmd/... ./internal/...` | **Actively enforced (NOT excluded)** — zero unhandled-error findings across both OS builds. |
| **G101** | `1 / 1` | [capabilitytoken.go:41](file:///d:/Project/KERNVEIL/internal/capabilitytoken/capabilitytoken.go#L41) | False positive on public constant `BearerModelLabel = "SIGNED_BEARER_CREDENTIAL_NOT_POP"` (`"CREDENTIAL"` substring trigger). |
| **G401 / G505** | `3 / 3` (`G401`), `2 / 2` (`G505`) | [artifact.go](file:///d:/Project/KERNVEIL/internal/artifact/artifact.go#L251), [staging.go:147](file:///d:/Project/KERNVEIL/internal/installer/staging.go#L147) | `staging.go` emits `cacache` v5 index line SHA-1 keys alongside stronger SRI `sha512` content integrity; `artifact.go` implements legacy registry SHA-1 compatibility alongside strongest-wins `SHA-512` > `SHA-256` verification. |
| **G204** | `1 / 4` | `execution.go:122`, `handshake_linux.go:{57,603}`, `stage2_linux.go:194` | Explicit `os/exec` / `syscall.Exec` wrappers on canonicalized non-shell `argv` and scrubbed allowlisted environments. |
| **G103** | `2 / 3` | `lock_windows.go:{51,92}`, `landlock_linux.go:{154,177}`, `seccomp_linux.go:163` | Required `unsafe.Pointer` conversions for Windows `LockFileEx` and Linux Landlock/seccomp kernel syscalls (explicitly bounds-checked). |
| **G304** | `26 / 31` | `tooltrust`, `supplypolicy`, `snapshot`, `safefs`, `installplan`, `installer`, `config`, `cli`, `checkpoint`, `cache`, `audit`, `artifact`, `cgroup_linux.go` (`5` Linux-only) | Operator-supplied config/audit/keystore paths and bounded `/sys/fs/cgroup/kernveil-*` or `os.OpenRoot`/`safefs` store operations. |

- **Inline `#nosec` Governance:** Exactly `17` inline `// #nosec` annotations exist (`cmd/kernveil-release/main.go`, `internal/checkpoint/checkpoint.go`, `internal/release/release.go`, `internal/sandbox/{landlock,launcher,seccomp}_linux.go`), every single one carrying an explicit documented bounds/rationale comment.
- **License Hygiene:** Compiled runtime (`./cmd/kernveil`) links `68` external modules (`Apache-2.0`, `MIT`, `BSD-3-Clause`, `BSD-2-Clause` documented in [THIRD_PARTY_NOTICES.md](file:///d:/Project/KERNVEIL/THIRD_PARTY_NOTICES.md)), with `0` ML/LLM/embeddings/vector-DB modules.
