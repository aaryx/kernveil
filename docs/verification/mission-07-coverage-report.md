# Mission 07 Test Coverage & Release Testing Report (`M07-008`, `M07-047`)

## 1. Whole-Repository & Package-Level Results (`Windows amd64`)

- **Command:** `scripts/dev/verify.ps1` (`go test -count=1 -coverpkg=... -coverprofile=coverage.out ./...`)
- **Aggregate Statement Coverage (`42` packages including `cmd/kernveil` and `cmd/kernveil-release`, `0` exclusions):** **`74.9%`** (up from `74.4%` baseline / `72.7%` Mission 06 baseline).
- **Subprocess CLI `GOCOVERDIR` (`TestSubprocessCLI_GOCOVERDIR`):** `PASS` (`cmd/kernveil` exercised via compiled instrumented binary).

| Package | Mission 07 Statement Coverage | Delta / Notes |
|---|---|---|
| `internal/buildinfo` | **88.5%** | New package (`TestCurrentDefaultsAndOverrides`, `TestParseSemverTag`, `FuzzParseVersion`) |
| `internal/provenance` | **80.5%** | Lifted from `74.7%` (+5.8pp; PEP 740 malformed bounds, `>16` limit, Fulcio `StatusUnsupported`, raw DSSE fallback) |
| `internal/checkpoint` | **78.1%** | Lifted from `71.6%` (+6.5pp; `Verify` nil keyring, structure violations, forged b64/Ed25519 signatures, `LoadAndVerify` tamper tests) |
| `internal/recovery` | **68.1%** | Lifted from `66.5%` (+1.6pp; `Dir()`, nonexistent snapshot/plan guards, TargetRoot mismatch refusal) |
| `internal/cli` | **59.6%** (isolated) | Lifted with `version --json`, `doctor --config`, `sandbox init` POSIX/non-Linux refusal, `proxy`/`run`/`snapshot`/`recovery`/`cache`/`install` negative exit codes |
| `internal/release` | **56.6%** (unit) | Archive determinism, Zip-Slip/symlink/traversal safety, `SHA256SUMS` negative & fuzz coverage (`BuildAll` additionally exercised via `cmd/kernveil-release` end-to-end dual builds) |

**Honest Accounting Note:** Aggregate `74.9%` remains below the `85%`/`90%` aspirational long-term threshold because platform-specific Linux kernel confinement (`//go:build linux && amd64`) and interactive stdio long-lived wait loops are measured strictly without excluding production files.
