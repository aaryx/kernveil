# Mission 07 Fuzzing & Security Mutation Report (`M07-036`)

## 1. Bounded Fuzz Campaigns (10s Each, 12 Workers, Windows `amd64`)

| Target | Package | Executions | New Corpus Entries | Crashes / Failures | Result |
|---|---|---|---|---|---|
| `FuzzParseVersion` | `internal/buildinfo` | `1,051,112` | `165` | `0` | **PASS** |
| `FuzzParseChecksums` | `internal/release` | `1,772,415` | `105` | `0` | **PASS** |
| `FuzzVerifyBundle` | `internal/provenance` | `707,384` | `284` | `0` | **PASS** |

- Total new Mission 07 targeted fuzz executions: **`3,530,911` (`0` crashes)**.
- `FuzzParseVersion` and `FuzzParseChecksums` are also wired into `.github/workflows/ci.yml` continuous bounded fuzz smoke replay alongside the existing 19 fuzz targets.

## 2. Isolated Temp-Copy Security Mutation Checks

Executed against an isolated copy of `go.mod`, `cmd/`, and `internal/` under `%TEMP%` without altering repository files:

| Mutant ID | Targeted Security Guard (`internal/release/release.go`) | Initial Outcome | Closure & Final Outcome |
|---|---|---|---|
| `MUT-07-01` | Disable leading-`/`, backslash `\`, Windows drive `:`, and NUL check in `validateArchiveMemberPath` | **SURVIVED (`exit=0`)** — zip-slip test used `../` caught by segment check only | Added negative cases for `/etc/passwd`, `pkg\evil`, and `C:outside.txt` in `TestVerifyArchiveSafetyRejectsTraversalAndSymlink`; retest **KILLED (`exit=1`)** |
| `MUT-07-02` | Bypass SHA-256 digest mismatch failure in `VerifyChecksums` | **KILLED (`exit=1`)** | **KILLED (`exit=1`)** |
