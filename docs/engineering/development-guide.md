# KERNVEIL Development Guide

## Prerequisites

- **Go 1.24+** (verified compatible with Go 1.24–1.27+ stdlib; zero external runtime dependencies in `go.mod`).
- **Windows PowerShell 5.1+** or **PowerShell 7 (`pwsh`)** for skill integrity checks (`scripts/skills/verify.ps1`).
- Optional security tools for CI/local audits: `golangci-lint`, `gosec`, `govulncheck`, `gitleaks`, `osv-scanner`.

## Exit Codes (`kernveil`)

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | General runtime or I/O error |
| `2` | CLI usage or strict configuration validation error |
| `3` | Supply-chain package policy denial (`package check`) |
| `4` | Audit hash-chain integrity verification failure (`audit verify`) |

## Engineering Standards

1. **Before relying on skills:** run `powershell -NoProfile -File scripts/skills/verify.ps1`.
2. **Zero external ML/LLM dependencies:** keep `go.mod` free of AI inference, embedding, or vector-DB SDKs.
3. **Strict stdout isolation:** never write logs or warnings to `os.Stdout` inside `internal/gateway` or `proxy` command paths.
4. **Testing workflow:** write failing positive and negative tests first (`test-driven-development`), test with `-race` on supported platforms, and report unexecuted checks honestly as `NOT RUN`.
