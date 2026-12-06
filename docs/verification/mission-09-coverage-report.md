# Mission 09 Cross-Platform Statement Coverage Report (`Task 21`)

**Windows Environment:** Go `go1.27.4 windows/amd64` (`CGO_ENABLED=0`), all `45` testable targets (`0` excluded files).  
**WSL2 Linux Environment:** Go `go1.27.4 linux/amd64` (`CGO_ENABLED=0`), `44` compiled `.test` binaries (`cmd/kernveil` has zero `*_test.go` files) executed per-package inside `wsl -d docker-desktop` (`6.6.87.2-microsoft-standard-WSL2`).

---

## 1. Aggregate Coverage Summary

| Metric | Covered / Total Statements | Statement % | Delta vs Mission 08.1 | Notes |
|---|---:|---:|---:|---|
| **Windows (`windows/amd64`) `go tool cover -func`** | `11,901 / 13,977` (exact block sum) | **`85.1%`** (`85.15%`) | **`+0.14%`** (`85.01%` -> `85.15%`) | Includes `cmd/kernveil` (`0/6`) and `cmd/kernveil-release` (`44/51`) |
| **WSL2 Linux (`linux/amd64`) deduplicated merge** | `12,519 / 15,165` | **`82.55%`** | **`+0.23%`** (`82.32%` -> `82.55%`) | Stage-2 `KERNVEIL_CONFINED_STAGE2=1` child execs do not emit into parent `-test.coverprofile`; minimal busybox WSL2 skips real `pip`/`npm` tests (verified on Windows + CI Ubuntu) |

---

## 2. Package-by-Package Statement Coverage Comparison

| Package | Windows `windows/amd64` | WSL2 Linux `linux/amd64` | Key Security Controls & Observations |
|---|---:|---:|---|
| `cmd/kernveil` | `0/6` (`0.00%`) | `0` tests | Thin CLI entrypoint (`cli.Run` tested directly) |
| `cmd/kernveil-release` | `44/51` (`86.27%`) | `41/51` (`80.39%`) | Deterministic builder CLI (`SOURCE_DATE_EPOCH`, manifest) |
| `internal/approval` | `432/524` (`82.44%`) | `432/524` (`82.44%`) | Single-use claims, `O_CREATE\|O_EXCL`, monotonic clock |
| `internal/artifact` | `255/295` (`86.44%`) | `255/295` (`86.44%`) | Strongest-wins hash verification, SSRF transport |
| `internal/audit` | `405/477` (`84.91%`) | `404/477` (`84.70%`) | SHA-256 chain, v1-v4 verification, secret redaction |
| `internal/authorization` | `96/106` (`90.57%`) | `96/106` (`90.57%`) | ActionDigest binding, single-use claim contention, revocations |
| `internal/buildinfo` | `54/61` (`88.52%`) | `54/61` (`88.52%`) | Link-time metadata & `v0.8.0-rc.2-dev` semver validation |
| `internal/cache` | `147/177` (`83.05%`) | `147/177` (`83.05%`) | Offline dependency & provenance caches |
| `internal/capability` | `9/9` (`100.00%`) | `9/9` (`100.00%`) | MCP capability firewall matrix |
| `internal/capabilitytoken` | `272/317` (`85.80%`) | `272/317` (`85.80%`) | Ed25519ctx capability tokens & verification |
| `internal/catalog` | `76/81` (`93.83%`) | `76/81` (`93.83%`) | Snapshot staleness & drift enforcement |
| `internal/checkpoint` | `144/169` (`85.21%`) | `144/169` (`85.21%`) | `kernveil-checkpoint-v1` Ed25519ctx ledger checkpoints |
| `internal/cli` | `2,647/3,212` (`82.41%`) | `2,660/3,212` (`82.81%`) | Fail-closed exit codes, pilot/policy/audit/sandbox commands |
| `internal/config` | `292/313` (`93.29%`) | `292/313` (`93.29%`) | Strict JSON decoding (`DisallowUnknownFields`, no duplicates) |
| `internal/depgraph` | `318/363` (`87.60%`) | `318/363` (`87.60%`) | npm & Python dependency graph parsing |
| `internal/evidence` | `198/247` (`80.16%`) | `196/247` (`79.35%`) | Signed forensic evidence bundles |
| `internal/execution` | `103/116` (`88.79%`) | `104/118` (`88.14%`) | Wait/Exit decoupling, env scrubbing |
| `internal/fingerprint` | `72/76` (`94.74%`) | `72/76` (`94.74%`) | Canonical tool schema fingerprinting |
| `internal/gateway` | `599/671` (`89.27%`) | `599/671` (`89.27%`) | Includes `D-09-01` (`null` args), `D-09-02` (interrupted claim), `D-09-03` (`bgWG`) |
| `internal/identity` | `318/374` (`85.03%`) | `318/374` (`85.03%`) | Workload & session identity persistence |
| `internal/incident` | `133/146` (`91.10%`) | `130/146` (`89.04%`) | Incident timeline reconstruction |
| `internal/installer` | `285/341` (`83.58%`) | `254/341` (`74.49%`) | Windows includes live `pip` & `npm` tests; minimal WSL2 busybox skips host `pip`/`npm` |
| `internal/installplan` | `147/179` (`82.12%`) | `147/179` (`82.12%`) | Digest-bound offline installation plans |
| `internal/keyring` | `315/371` (`84.91%`) | `312/371` (`84.10%`) | Ed25519ctx key-purpose separation |
| `internal/netguard` | `54/65` (`83.08%`) | `54/65` (`83.08%`) | SSRF & DNS-rebinding dial guard |
| `internal/pkgid` | `195/216` (`90.28%`) | `195/216` (`90.28%`) | PEP 503 / npm scope normalization |
| `internal/policy` | `203/224` (`90.63%`) | `203/224` (`90.63%`) | Deterministic default-deny MCP evaluator |
| `internal/protocol` | `111/127` (`87.40%`) | `111/127` (`87.40%`) | Bounded JSON-RPC 2.0 & MCP lifecycle state machine |
| `internal/provenance` | `597/685` (`87.15%`) | `597/685` (`87.15%`) | Rooted Sigstore verification + `D-09-04` `TrustRootStore` locking |
| `internal/recovery` | `408/536` (`76.12%`) | `408/536` (`76.12%`) | `os.OpenRoot` bounded recovery & conflict detection |
| `internal/registry` | `243/269` (`90.33%`) | `243/269` (`90.33%`) | PyPI & npm metadata clients |
| `internal/release` | `236/265` (`89.06%`) | `236/265` (`89.06%`) | Archive builder & checksum verification |
| `internal/runtimeexec` | `164/223` (`73.54%`) | `192/223` (`86.10%`) | `CONFINED` dispatch path exercised on WSL2 Linux (`86.10%`) |
| `internal/safefs` | `140/179` (`78.21%`) | `140/173` (`80.92%`) | `flock`/`LockFileEx`, fault injection, strict JSON |
| `internal/sandbox` | `598/701` (`85.31%`) | `1,211/1,897` (`63.84%`) | Includes `D-09-05` symlinked writable path fix; Linux statement count excludes post-`fork`/`exec` stage-2 child stats |
| `internal/sbom` | `96/103` (`93.20%`) | `96/103` (`93.20%`) | CycloneDX & SPDX structural validation |
| `internal/schema` | `230/259` (`88.80%`) | `230/259` (`88.80%`) | Deterministic JSON Schema validator |
| `internal/snapshot` | `365/432` (`84.49%`) | `371/434` (`85.48%`) | Root-confined workspace snapshots |
| `internal/supplychain` | `103/105` (`98.10%`) | `103/105` (`98.10%`) | Integrated artifact/provenance/OSV/typosquat pipeline |
| `internal/supplypolicy` | `281/324` (`86.73%`) | `281/324` (`86.73%`) | Supply-chain & `EvaluatePlanMeta` fail-closed policy |
| `internal/tooltrust` | `186/223` (`83.41%`) | `186/223` (`83.41%`) | Trust store signing & drift detection |
| `internal/typosquat` | `165/175` (`94.29%`) | `165/175` (`94.29%`) | Deterministic edit/confusable detector |
| `internal/vuln` | `165/184` (`89.67%`) | `165/184` (`89.67%`) | Bounded OSV client & fixture provider |
