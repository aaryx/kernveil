# KERNVEIL — CLI Acceptance Results (Mission 00.1)

**Verification Date:** 2026-11-29  
**Host Platform:** Windows 11 (`windows/amd64`)  
**Binary Verified:** `.artifacts/kernveil.exe` (`10,973,184` bytes, built with `go1.27.4`)  
**Unit Suite (`internal/cli`):** `PASS` (`-race`, `2.276s` in `verify.ps1`; direct unit statement coverage `67.3%`)

## Executed Real-Binary Subprocess Checks

| Command | Scenario | Expected Exit | Observed Exit | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| `kernveil.exe version --json` | Machine-readable version & `runtime_ai_ml_deps: false` check | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe doctor --json` | Capability check (`gateway_mode_ready: true`, `confined_mode_ready: false`) | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe init --output <tmp>/kernveil.json` | Fresh default-deny config generation | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe init --output <tmp>/kernveil.json` | Silent overwrite refusal without `--force` | `2` (`ExitUsageOrConfig`) | `2` | `PASS` |
| `kernveil.exe init --output <tmp>/kernveil.json --force` | Explicit overwrite with `--force` | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe policy validate --config <tmp>/kernveil.json --json` | Valid default config | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe policy validate --config <tmp>/bad.json` | Reject `mode: "CONFINED"` (`NOT IMPLEMENTED`) | `2` (`ExitUsageOrConfig`) | `2` | `PASS` |
| `kernveil.exe policy explain --config <tmp>/allow.json --tool fs_read --args '{"path":"README.md"}' --json` | Explicit allow evaluation | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe policy explain --config <tmp>/allow.json --tool shell_exec --json` | Default-deny evaluation (`allowed: false`) | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe no-such-cmd` / `kernveil.exe` (empty args) | Unknown/empty command fail-closed usage rejection | `2` (`ExitUsageOrConfig`) | `2` | `PASS` |
| `kernveil.exe proxy --config <tmp>/allow.json -- .artifacts/mockmcp.exe` | 7-frame interactive MCP stdio session + clean EOF | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe audit list --audit <tmp>/audit.jsonl --json` | Read persisted JSONL audit records | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe audit verify --audit <tmp>/audit.jsonl --json` | Verify 5-record clean SHA-256 hash chain | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe audit verify --audit <tmp>/audit.jsonl --json` | Detect 1-field mutation in persisted journal | `4` (`ExitIntegrityFailed`) | `4` | `PASS` |
| `kernveil.exe package check --registry pypi --name requests --json` | Live read-only PyPI metadata query (`2.34.2`, 198d) | `0` (`ExitOK`) | `0` | `PASS` |
| `kernveil.exe package check --registry npm --name express --json` | Live read-only npm metadata query (`5.3.0`, 51d < 90d threshold) | `3` (`ExitPolicyDenied`) | `3` | `PASS` |
| `kernveil.exe package check --registry pypi --name nonexistent-kernveil-typosquat-999 --json` | Nonexistent package HTTP 404 fail-closed | `3` (`ExitPolicyDenied`) | `3` | `PASS` |

## Additional CLI Unit Tests Added in Mission 00.1

Expanded [`internal/cli/cli_test.go`](file:///d:/Project/KERNVEIL/internal/cli/cli_test.go) with `TestCLI_DoctorHelpAuditListAndErrorPaths` covering:
- `help`, empty arguments, unknown command, plain-text `version`, `doctor` with valid/invalid config
- Plain-text `policy explain` with valid and malformed `--args` JSON, unknown `policy` subcommand
- Offline `package check` validation failures (`cargo`, insecure `http://` `--registry-url`, invalid `--config`)
- `proxy` missing upstream command rejection
- `audit list` plain/`--json`/missing journal and unknown `audit` subcommand

## Honest Limits

- Linux binary CLI runtime acceptance (`GOOS=linux`) was cross-compiled (`EXIT=0`) but **NOT RUN** on a Linux kernel in this session (WSL2 `Debian` image missing `ext4.vhdx`; Docker daemon stopped).
- `proxy` relies on the parent host draining `stderr` concurrently; in a 1,000-call endurance test without a stderr reader thread, repeating diagnostic lines filled the 4 KB Windows stderr pipe buffer until a stderr reader thread was attached.
