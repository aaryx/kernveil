# ADR-0002: CLI Framework and Strict Configuration Format

**Status:** Accepted (Mission 00)

## Context
Mission 00 requires deterministic CLI subcommands (`version`, `doctor`, `init`, `proxy`, `policy validate`, `policy explain`, `package check`, `audit list`, `audit verify`), strict stream separation (`stdout` reserved for MCP frames in `proxy`), and fail-closed configuration parsing rejecting unknown fields and duplicate keys.

## Decision
1. **CLI:** Implement a lightweight, testable subcommand router in `internal/cli` over stdlib `flag.NewFlagSet` with explicit `Stdout`/`Stderr`/`Stdin` injection, deterministic exit codes (`0` OK, `1` runtime/error, `2` usage/config error, `3` policy denied, `4` integrity/verification failure), and `Silence`-style single error handling. Defer `spf13/cobra` unless subcommand/completion complexity in Mission 01+ justifies its dependency tree; explicitly reject `spf13/viper`.
2. **Configuration format:** Use **strict JSON (`kernveil.json`)** validated via recursive JSON token inspection (rejecting duplicate keys, trailing data, and unknown fields via `DisallowUnknownFields`) rather than YAML (`gopkg.in/yaml.v3` is unmaintained and YAML implicit typing/anchors add parser-differential risk).

## Consequences
- Zero external parser bugs or dependency CVEs; deterministic config loading with clear precedence (CLI flags -> allowlisted `KERNVEIL_*` env vars where supported -> explicit `--config` path -> no implicit `cwd` untrusted auto-loading).
- Users write explicit JSON configs (`kernveil init` generates a safe starter `kernveil.json`).
