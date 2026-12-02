# Mission 03.1 Security & Static Scanner Report

**Mission:** 03.1  
**Workspace Go Toolchain:** Go `1.27.4` (`CGO_ENABLED=0`, zero runtime third-party Go module dependencies in `go.mod`)

---

## Executed Scanners & Static Audits

| Check | Tool / Version | Scope | Outcome | Details |
|---|---|---|---|---|
| Dependency & Stdlib Vulnerability Scan | `govulncheck` (`v1.1.4`, `.tools\bin\govulncheck.exe`) | `./...` (`windows/amd64`) | `PASS` | `No vulnerabilities found.` Root cause of Mission 03 failure resolved via `GOROOT` pointing to `.tools\go` (fixed in `scripts/dev/verify.ps1`). |
| Compiler Static Analysis | `go vet ./...` (`1.27.4`) | All 30 packages | `PASS` | Clean across portable & Linux packages (`0` findings). |
| Go Formatting Check | `gofmt -l cmd internal testdata tests` | All Go files | `PASS` | Clean (`0` unformatted files). |
| Race Detector Suite | `go test -race -count=1 ./...` | All 29 testable packages on Windows | `PASS` | Zero data races reported. |
| Production Security Pattern Audit | `Select-String` across non-test `cmd/` & `internal/` `*.go` | `math/rand`, `InsecureSkipVerify`, `unsafe.`, `exec.Command`, `http://` | `PASS` | `0` `math/rand` matches; `0` `InsecureSkipVerify` matches; `unsafe.Pointer` isolated solely to Linux syscall wrappers (`landlock_linux.go`, `seccomp_linux.go`); `exec.Command*` isolated to `internal/execution/execution.go` (`ModeUnconfined`) and `internal/sandbox/handshake_linux.go` (`Stage2Subcommand`); `"http://"` appears only in scheme-rejection logic (`depgraph.go`, `pkgid.go`). |

---

## Optional Third-Party Scanners Not Installed Locally (`NOT RUN`)

Verified not present in `PATH` or `.tools\bin\`:
- `gosec`: `NOT RUN` (binary not installed; `.github/workflows/ci.yml` keeps native `go vet` + `govulncheck`).
- `golangci-lint`: `NOT RUN` (binary not installed).
- `gitleaks`: `NOT RUN` (binary not installed; zero hardcoded secrets observed in source audit).
- `osv-scanner`: `NOT RUN` (binary not installed; `go.mod` carries zero runtime external dependencies and `govulncheck` covers Go stdlib/toolchain).
- `semgrep`: `NOT RUN` (binary not installed).
