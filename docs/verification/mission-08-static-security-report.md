# Mission 08 Static Analysis & Vulnerability Scan Report (`v0.8.0-rc.1`)

All scans executed locally against the updated Mission 08 tree (including `github.com/sigstore/sigstore-go@v1.4.1` and fixes `D-08-01`..`D-08-06`):

| Tool | Version | Scope / Flags | Result |
|---|---|---|---|
| **`govulncheck`** (Windows/amd64) | `v1.10.0` (symbol scan) | `./...` | **PASS** — `No vulnerabilities found.` (`exit 0`) |
| **`govulncheck`** (`GOOS=linux GOARCH=amd64`) | `v1.10.0` (symbol scan) | `./...` | **PASS** — `No vulnerabilities found.` (`exit 0`, resolved Go `1.27.4` `v1.1.4` panic) |
| **`gosec`** | `.tools/bin/gosec.exe` | `-quiet -exclude=G101,G103,G104,G204,G304,G401,G505 ./cmd/... ./internal/...` | **PASS** — `0` findings (`exit 0`) |
| **`actionlint`** | `.tools/bin/actionlint.exe` | `-no-color` across `.github/workflows/*.yml` | **PASS** — `0` findings (`exit 0`) |
| **`gofmt`** | Go `1.27.4` | `cmd internal testdata tests` | **PASS** — clean (`exit 0`) |
| **Workspace Skill Integrity (`scripts/skills/verify.ps1`)** | Builtin verifier | `20` active skills, `45` files | **PASS** — unchanged |
| **GitHub Secret Scanning / Push Protection / Dependabot** | Remote repo (`aaryx/kernveil`) | Live API inspection | **Enabled** (`2` open CI action PRs aligned in `ci.yml`) |
| **Branch Protection (`main`)** | Remote repo (`aaryx/kernveil`) | `gh api .../branches/main/protection` | **Not enabled (`HTTP 404`)** — documented honest governance gap |
