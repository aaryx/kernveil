# KERNVEIL Independent Reviewer Reproduction Guide (`Task 17`)

Separates **source checkout verification**, **Linux kernel confinement verification**, and **signed release artifact verification** so an external reviewer can validate claims without guesswork.

---

## 1. Prerequisites

| Verification Tier | Required Tools | Notes |
|---|---|---|
| **Quick Portable Smoke (5–10 min)** | Go `1.27.4` (`GOTOOLCHAIN=local`), GCC/MinGW-w64 (only for `-race`; omit `-race` for fast CGO-free build check) | Runs on Windows, Linux, or macOS; zero network access required |
| **Linux Kernel Enforcement Gate** | Linux `x86_64` kernel with unprivileged userns + Landlock ABI `>= 3` + seccomp (`docker-desktop`/WSL2 `6.6.87.2+` or native Ubuntu/Debian/Fedora), `pip3` + `npm` for offline installer tests | Fails closed on unsupported hosts; never silently downgrades |
| **Release Artifact Authenticity** | `gh` (`>= 2.49`) OR `cosign` (`v2.4+` / `v3+`), `sha256sum` / `Get-FileHash` | Verifies published GitHub Release assets against pinned workflow identity |
| **Optional Deep Scanners** | `govulncheck@v1.10.0`, `gosec@v2.30.0`, `actionlint@v1.7.12`, `osv-scanner`, `scorecard` | First three run via `go run` or CI; last two require separate install |

---

## 2. Mode A — Fast Auditor Smoke Path (5–10 Minutes)

Verify core security invariants directly from a clean source clone:

```bash
# 1. Verify pinned module integrity & zero ML/LLM runtime dependencies
go mod verify
go list -m all | grep -iE 'openai|anthropic|langchain|ollama|chromadb|pinecone|weaviate|milvus|qdrant|onnx|tensorflow|pytorch|sentencepiece' && exit 1 || true

# 2. Static & vet hygiene
gofmt -l cmd internal testdata tests
go build ./...
go vet ./...

# 3. High-risk boundary & protocol regression suites (-race)
go test -race -count=1 \
  ./internal/gateway \
  ./internal/provenance \
  ./internal/sandbox \
  ./internal/authorization \
  ./internal/capabilitytoken \
  ./internal/recovery \
  ./internal/netguard \
  ./internal/cli \
  ./tests/integration
```

On Windows development hosts with the pinned repository wrapper:
```powershell
powershell -NoProfile -File scripts\dev\go.ps1 test -race -count=1 ./internal/gateway ./internal/provenance ./internal/sandbox ./internal/authorization ./internal/recovery
```

---

## 3. Mode B — Full Cross-Package, Fuzz & Confinement Qualification

```bash
# 1. Full portable suite with race detector and coverage profile
go test -race -count=1 -coverprofile=coverage.out ./...
go tool cover -func=coverage.out | tail -n 1

# 2. Native Linux CONFINED platform harness (self-contained, synthetic-only)
sh scripts/dev/platform-qualification/qualify-linux.sh --require-confined

# 3. Native Linux Go kernel enforcement tests
go build -o .artifacts/ci-bin/confinedmcp ./testdata/confinedmcp
KERNVEIL_CONFINEDMCP_BIN="$PWD/.artifacts/ci-bin/confinedmcp" \
  go test -v -count=1 ./internal/sandbox ./internal/runtimeexec ./internal/installer ./internal/approval ./tests/integration

# 4. Offline CLI + Sigstore provenance smoke demonstration
sh examples/demo/demo.sh
```

> [!NOTE]
> On minimal BusyBox/Container Linux hosts without a local Go SDK, cross-compile `cmd/kernveil` and `testdata/confinedmcp` on the workstation and pass `--kernveil` to `qualify-linux.sh` (`KERNVEIL_BIN`/`MOCKMCP_BIN` to `examples/demo/demo.sh`).

---

## 4. Mode C — Published Release Artifact & Provenance Verification (`v0.8.0-rc.2`)

To audit shipped binaries independently of local source builds:

1. Follow [docs/user-guides/verify-release.md](../../user-guides/verify-release.md) to verify `SHA256SUMS.sigstore.json` via `cosign verify-blob` AND archive SLSA provenance via `gh attestation verify` against `aaryx/kernveil/.github/workflows/release.yml@refs/tags/v0.8.0-rc.2`.
2. Reproduce the exact release tarballs/zips cleanly from commit tag source:
   ```bash
   go run ./cmd/kernveil-release -repo . -out .artifacts/repro \
     -version v0.8.0-rc.2 -commit a84f3416d5a2184150605265c7585a37c41cc640 \
     -channel rc -status pre-release -epoch <TAG_COMMIT_UNIX_EPOCH>
   ```
3. Verify byte-for-byte checksum match against downloaded `SHA256SUMS`.
