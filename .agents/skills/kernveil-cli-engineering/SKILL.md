---
name: kernveil-cli-engineering
description: "Design and review Go CLIs for KERNVEIL: command taxonomy, flag vs Cobra criteria, strict fail-closed configuration precedence, log/slog redacted stderr logging, versioned JSON stdout, and deterministic exit codes."
metadata:
  version: "1.0.0"
  domains: "J A K"
---

# kernveil-cli-engineering

## Purpose and Scope

Provide specialist CLI, configuration, and structured-logging engineering guidance for Go command-line interfaces without prematurely selecting Cobra, Viper, or a configuration file format prior to Mission 00.

## Activation Triggers

Use when:
- Designing or reviewing CLI command hierarchies, flags, argument parsing, exit codes, machine-readable JSON outputs, or shell completion.
- Implementing configuration loading, precedence rules, validation, file permissions, or `log/slog` structured diagnostics.

Do not use for:
- Core MCP JSON-RPC wire protocol semantics (use `kernveil-mcp-protocol`).
- Cryptographic audit records (use `kernveil-audit-integrity` — diagnostic logs are NOT mandatory audit logs).

## Engineering Guidance

### 1. Command Architecture and Framework Selection
- **Compare stdlib `flag` vs `spf13/cobra` honestly in Mission 00** based on actual subcommand depth, shared persistent flags, help generation, and shell completion needs. Do not pull in `spf13/viper` automatically — Viper adds substantial transitive dependencies, fuzzy case-insensitive/type-coercion edge cases, and silent precedence surprises unless strictly justified and locked down.
- **Keep `cmd/` thin:** CLI commands parse/validate inputs, wire explicit dependencies, call domain services, render output, and map errors to exit codes. Never embed policy evaluation or business logic inside flag callbacks or `PreRun` globals.
- **Cobra safety practices (if Cobra is chosen in Mission 00):**
  - Always use `RunE` / `PreRunE` rather than `Run` + `os.Exit`, so defers run and commands remain unit-testable.
  - Set `SilenceUsage: true` and `SilenceErrors: true` on the root command and handle formatted error reporting in one place (`main`), preventing runtime errors from dumping full usage help onto stderr.
  - Write exclusively to `cmd.OutOrStdout()` and `cmd.ErrOrStderr()` (never hardcode `os.Stdout`/`os.Stderr` inside subcommands) so tests capture streams deterministically.
  - Explicitly validate positional args (`cobra.NoArgs`, `cobra.ExactArgs(n)`) so stray arguments never silently pass.

### 2. Stream Discipline and Machine-Readable Contracts
- **Strict stdout vs stderr separation:**
  - `stdout`: primary command output only (human table or `--json` versioned payload — or MCP stdio protocol frames when running as a stdio gateway!). **Zero logs, banners, warnings, or progress text on stdout.**
  - `stderr`: diagnostics, structured logs, interactive prompts (or TTY `/dev/tty` where explicitly designed), and concise error summaries.
- **Versioned JSON output (`--json`):** include an explicit `schema_version` field, stable field names, deterministic ordering (sorted keys/slices), and documented error JSON shape when `--json` is active.
- **Deterministic exit-code contract:** define and freeze distinct non-zero exit codes in Mission 00 (e.g., `0` success, `1` general/runtime error, `2` CLI usage/config validation error, distinct documented codes for policy denial vs verification failure vs unsupported platform). Never collapse tool failure and security-policy denial into an ambiguous code without explicit structured indication.

### 3. Secure Configuration Loading
- **Explicit precedence order (highest to lowest):** explicit CLI flags -> explicit allowlisted `KERNVEIL_*` environment variables -> explicit config file (`--config`) -> user/system config path -> safe hardened defaults. Never silently merge untrusted project-local config files without explicit user opt-in/trust verification!
- **Strict unknown-key rejection:** fail closed on unknown config keys, duplicate keys, invalid types, zero/negative security timeouts, or contradictory security flags (e.g., `"verify": "fasle"` or `"timeout": 0`).
- **Validate completely before side effects:** parse, normalize, and validate the full effective config before opening network listeners, spawning processes, or mutating files.
- **Filesystem permission checks:** refuse to load secret-bearing config/key files with overly permissive modes (e.g., group/world readable on POSIX) where required; create config files with `0600` and directories with `0700`.

### 4. Structured Logging (`log/slog`) and Redaction
- Prefer stdlib `log/slog` writing to `stderr` (or configured diagnostic sink) with explicit levels (`debug`, `info`, `warn`, `error`) and low-cardinality message templates plus structured attributes.
- **Redaction wrapper:** wrap `slog.Handler` (or `ReplaceAttr`) to scrub secret-named keys (`token`, `secret`, `password`, `authorization`, `cookie`, `private_key`, `api_key`), bearer/JWT/key prefixes, and control characters/newlines (`\r`, `\n`, ANSI escape sequences) to prevent log injection and terminal escape attacks.
- **Never treat CLI diagnostics as the mandatory tamper-evident audit log.**

### 5. Non-Interactive, Approval, and Shell Completion Safety
- Support explicit non-interactive mode (fail closed when an interactive approval is required and stdin is not a TTY or `--non-interactive` is set; never auto-approve by default).
- Shell completion commands must not execute untrusted external commands or print secrets; treat dynamic completion arguments as untrusted input.

## Security Invariants

- Invalid configuration, unknown keys, missing required security parameters, or non-TTY unapproved actions fail closed with non-zero exit codes.
- Protocol stdio mode must guarantee zero diagnostic bytes on `stdout`.
- No secret material appears in argv (avoid `--secret=VALUE` flags that leak via `ps` / `/proc/<pid>/cmdline`; prefer stdin, file descriptor, or `0600` file path), stderr logs, or `--json` output.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| Logging to `os.Stdout` or using `fmt.Println` for status | Corrupts `--json` pipelines and breaks MCP stdio JSON-RPC framing | Route all diagnostics to `stderr` / `cmd.ErrOrStderr()` |
| Calling `os.Exit` deep inside subcommands | Skips `defer` cleanup (locks, temp files, audit flushes) and blocks unit testing | Return errors up to `main`; map exit codes once after cleanup |
| Passing secrets via CLI flags (`--token=...`) | Visible to other local processes via `ps` / `/proc/pid/cmdline` and shell history | Read secrets from protected file (`0600`), FD, or isolated env var |
| Silently ignoring unknown config keys | Typo in security policy key silently leaves default or wrong behavior | Enable strict decoding / reject unknown and duplicate keys |
| Auto-loading `.kernveil.yaml` from untrusted `cwd` | Malicious cloned repository overrides security policy or sandbox config | Require explicit `--config` or trusted workspace enrollment |

## Required Verification Procedures

1. Table-driven CLI tests using captured stdout/stderr buffers verifying every exit code, `--json` schema, and zero stderr/stdout cross-contamination.
2. Negative config tests: unknown keys, duplicate keys, malformed syntax, zero/negative bounds, insecure file modes, and untrusted `cwd` non-loading.
3. Secret-canary tests verifying redaction in `slog` output and sanitized terminal escape sequences.
4. Non-TTY stdin tests confirming interactive approval prompts fail closed instead of hanging or auto-approving.

## Explicit Limitations

- This skill does not select Cobra, Viper, YAML/TOML/JSON config format, or final subcommand names; those belong to Mission 00.
- POSIX permission mode enforcement differs on Windows/WSL2 DrvFs; document platform-specific permission semantics honestly.

## Authoritative References

- [spf13/cobra](https://github.com/spf13/cobra)
- [pkg.go.dev/flag](https://pkg.go.dev/flag)
- [pkg.go.dev/log/slog](https://pkg.go.dev/log/slog)
- [Go Documentation](https://go.dev/doc/)

## Acceptance Criteria

- Every CLI command separates stdout data from stderr diagnostics, returns deterministic exit codes, and runs all cleanup defers before exit.
- Configuration parsing fails closed on unknown/invalid keys and never auto-loads untrusted workspace policies.
- Automated tests prove exit-code contracts, JSON schemas, secret redaction, and non-TTY fail-closed behavior.
