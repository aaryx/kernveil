# KERNVEIL — Static Security & Dependency Analysis (Mission 00.1)

**Verification Date:** 2026-11-29  
**Module Scope:** `github.com/kernveil/kernveil` (`26` Go source/test files across `cmd/`, `internal/`, `testdata/`, `tests/`)

## 1. Formatting, Build, Vet & Dependency Hygiene

| Check | Command | Result | Findings |
| :--- | :--- | :--- | :--- |
| Code formatting | `.tools/go/bin/gofmt.exe -l cmd internal testdata tests` | `PASS` | `0` unformatted files |
| Static analyzer (`go vet`) | `go vet ./...` | `PASS` | `0` warnings/errors |
| External Go module check | `go list -m all` | `PASS` | Only `github.com/kernveil/kernveil` (`0` third-party deps) |
| Production dependency closure | `go list -f '{{if not .Standard}}{{.ImportPath}}{{end}}' -deps ./cmd/kernveil` | `PASS` | Exclusively stdlib + `github.com/kernveil/kernveil/internal/*` (`0` ML/LLM/vector/inference deps) |

## 2. Vulnerability Scan (`govulncheck`)

- **Tool:** Pinned `golang.org/x/vuln/cmd/govulncheck@v1.1.4` installed strictly outside `go.mod` into gitignored `.tools/bin/govulncheck.exe`.
- **Command:** `govulncheck.exe -C D:\Project\KERNVEIL ./...`
- **Observed Result:** `No vulnerabilities found.` (`EXIT=0`).

## 3. Source-Level Security Pattern Scan (26 Go Files)

Scanned all `.go` files under `cmd/`, `internal/`, `testdata/`, `tests/`:
- `unsafe.*`, `math/rand`, `crypto/md5`, `crypto/sha1`, `InsecureSkipVerify`: `0` matches.
- Credential/private-key token regex (`AKIA...`, `BEGIN ... PRIVATE KEY`, `sk-...`, `ghp_...`): `0` matches.
- Subprocess spawning: `internal/execution/execution.go:97` invokes `exec.Command(spec.Command, spec.Args...)` directly with argument separation (no shell invocation `sh -c`/`cmd /c`).
- `http://` literals: Appear solely in negative security tests (`internal/cli/cli_test.go:148`, `internal/registry/registry_test.go:16,17,20`) confirming HTTPS-only rejection in `registry.NewPyPIClient` / `registry.NewNPMClient`.

## 4. Scanners Not Run

- `gosec` and `golangci-lint` and `gitleaks` external binaries were not installed into `.tools/bin`; status for those optional third-party analyzers is `NOT RUN` (mitigated for Mission 00.1 via `go vet`, `govulncheck@v1.1.4`, and direct static pattern audit).
