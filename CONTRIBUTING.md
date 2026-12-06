# Contributing to KERNVEIL

Contributions are welcome, especially security tests, Linux kernel compatibility checks, bug fixes, and documentation improvements. Please follow these engineering and security standards before opening a pull request.

## Prerequisites

- **Go:** Go `1.27.4` (pure Go, `CGO_ENABLED=0` for builds; `-race` requires a host C compiler such as MinGW-w64 on Windows or GCC on Linux).
- **Platform:** Portable core (`GATEWAY`, policy, supply-chain evaluation, CLI) builds and tests on Windows, Linux, and macOS (`linux/amd64`, `darwin/amd64`, `windows/amd64`). Real kernel confinement (`CONFINED`) requires `linux/amd64` with Linux namespaces, Landlock ABI >= 3, `seccomp-bpf`, and `PR_SET_NO_NEW_PRIVS`.
- **Workspace Skills (optional for building):** Contributor automation does not require external skill libraries at build time. If using the locked repository skills under `.agents/skills/`, run verification first:
  ```powershell
  powershell -NoProfile -File scripts/skills/verify.ps1
  ```

## Local Setup & Verification

```bash
# 1. Clone and verify formatting, build, and vet
git clone https://github.com/aaryx/kernveil.git
cd kernveil
gofmt -l cmd internal testdata tests
go build ./...
go vet ./...

# 2. Run unit, integration, and adversarial tests with race detection
go test -race -count=1 ./...

# 3. Run cross-platform compilation checks
GOOS=linux GOARCH=amd64 go build ./...
GOOS=darwin GOARCH=amd64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
```

On Windows development hosts with WSL2 + `.tools/go`, run:

```powershell
powershell -NoProfile -File scripts/dev/verify.ps1
powershell -NoProfile -File scripts/dev/verify-linux.ps1
```

## Non-Negotiable Engineering Invariants

1. **Zero external runtime ML/LLM/embeddings/vector-DB dependencies** — `kernveil` is strictly deterministic.
2. **No unnecessary third-party runtime Go modules** without explicit architectural justification and ADR review (currently pinned strictly to rooted `github.com/sigstore/sigstore-go` + `google.golang.org/protobuf` per [ADR-0023](docs/adr/ADR-0023-rooted-sigstore-verification.md); see [dependency-assurance.md](docs/security/external-review/dependency-assurance.md)).
3. **Default-deny & fail-closed:** unknown fields, validation failures, missing audit sinks, or missing Linux kernel controls must refuse cleanly rather than silently degrading.
4. **Tests before fixes (Red-Green-Refactor):** bug fixes and security hardening must include positive and negative regression tests verified with `-race`.
5. **Honest claims & evidence:** never report unexecuted checks, skipped kernel tests, or mock tests as real kernel/installer passes.

## Pull Request & Commit Conventions

- Use concise imperative subjects (e.g., `fix(sandbox): ...`, `docs: ...`, `test(gateway): ...`, `ci: ...`).
- Keep third-party licenses and notices intact (`LICENSE`, `THIRD_PARTY_NOTICES.md`, `.agents/skills/*/ATTRIBUTION.md`).
- Never commit private credentials, API tokens, `.env` files, compiled binaries, coverage profiles, or local `.kernveil-audit/` state.
- Update relevant architecture, security contract, or verification docs whenever behavior or CLI flags change.

## Reporting Security Issues

Do **not** report security vulnerabilities through public issues or pull requests. Follow [SECURITY.md](SECURITY.md).
