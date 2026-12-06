# KERNVEIL 5-Minute Offline Demo (`v0.8.0-rc.2`)

This self-contained demo walks through core KERNVEIL protections completely **offline** with zero external accounts, registries, or AI API keys:

1. **Validate policy & inspect host confinement capabilities**
2. **Discover tools & detect fingerprint trust requirements (`GATEWAY`)**
3. **Mediate a live stdio MCP session with default-deny enforcement & tamper-evident audit logging**
4. **Verify a pinned Sigstore OIDC release provenance bundle offline (`TrustRootStore`)**

---

## Quick Run

### Build Binaries (from repository root)
```bash
go build -o ./bin/kernveil ./cmd/kernveil
go build -o ./bin/mockmcp ./testdata/mockmcp
```

### Run on Windows (PowerShell)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File examples\demo\demo.ps1
```

### Run on Linux / macOS (Bash)
```bash
bash examples/demo/demo.sh
```

Both scripts create an isolated temporary demo directory (`$TMPDIR` / `New-TemporaryFile` cleanup safe), run zero-network offline commands, and clean up temporary state or print paths if you inspect them.

---

## What It Demonstrates

| Step | Command | Security Invariant Shown |
|---|---|---|
| 1 | `kernveil version --json` & `kernveil doctor --json` | Honest platform capability probe (no fake confinement claim on non-Linux) |
| 2 | `kernveil init` + `kernveil policy validate` | Default-deny baseline (`default_action: DENY`) |
| 3 | `kernveil tools list --config ... -- ./bin/mockmcp` | Strict MCP discovery without executing tools (`INV-04`) |
| 4 | `kernveil audit verify --json` | Sequential SHA-256 hash-chain verification (`INV-03`) |
| 5 | `kernveil provenance root init` + `kernveil provenance verify` | Offline rooted Fulcio + Rekor + OIDC verification on `v0.7.0-rc.1` fixture (`ADR-0023`) |
