# Mission 08 Coverage Qualification Report (`v0.8.0-rc.1`)

**Measurement Command:** `scripts/dev/verify.ps1` (`go test -count=1 -timeout=180s -coverpkg=<all 42 cmd/internal packages> -coverprofile=coverage.out ./...`)  
**Total Windows/amd64 Statement Coverage:** **`78.5%`** (improved from `75.4%` Mission 08 baseline across all 42 packages — **zero files excluded**)

> Note on Honest Accounting: `cmd/kernveil/main.go` (`0%` thin `os.Exit` trampoline), OS-specific Windows stubs vs `*_linux.go` kernel confinement files (`internal/sandbox`, `internal/cli`, `internal/runtimeexec`), and defensive OS I/O error guards keep total Windows cross-package coverage at `78.5%` rather than `85%`. All Linux kernel confinement paths are executed directly in WSL2 via `scripts/dev/verify-linux.ps1` (`ALL LINUX KERNEL GATES PASSED`) and CI `linux-kernel-enforcement`.

## Per-Package Mean Function Coverage (`coverage.out`)

| Package | Mean Func Coverage | Functions | Focus / Security Tier |
|---|---:|---:|---|
| `internal/capability` | `100.0%` | 3 | Tier-1 Core Auth/Firewall |
| `internal/fingerprint` | `97.7%` | 5 | Tier-1 MCP Trust |
| `internal/supplychain` | `94.9%` | 8 | Tier-1 Supply Chain |
| `internal/config` | `94.5%` | 15 | Tier-1 Schema & Policy |
| `internal/netguard` | `91.6%` | 5 | Tier-1 SSRF Guard |
| `internal/typosquat` | `91.3%` | 9 | Tier-1 Supply Chain |
| `internal/release` | `91.2%` | 18 | Tier-1 Release Determinism |
| `internal/policy` | `91.0%` | 13 | Tier-1 Default-Deny Policy |
| `internal/supplypolicy` | `90.8%` | 18 | Tier-1 Supply Chain Policy |
| `internal/incident` | `89.8%` | 5 | Forensics |
| `internal/registry` | `89.4%` | 14 | Tier-1 Registry Client |
| `internal/gateway` | `89.3%` | 51 | Tier-1 MCP Gateway |
| `internal/identity` | `89.2%` | 28 | Tier-1 Crypto Sessions |
| `internal/buildinfo` | `88.8%` | 3 | Release Metadata |
| `internal/keyring` | `88.4%` | 36 | Tier-1 Ed25519ctx Keyring |
| `internal/execution` | `88.2%` | 14 | Process Supervisor (`D-08-03` fixed) |
| `internal/pkgid` | `87.8%` | 14 | Package Identity |
| `internal/protocol` | `87.7%` | 14 | JSON-RPC Parser |
| `internal/provenance` | `87.3%` | 36 | Rooted Sigstore & Bundles |
| `internal/artifact` | `87.2%` | 22 | Artifact Verifier/CAS |
| `internal/checkpoint` | `86.6%` | 11 | Audit Checkpoints |
| `internal/cache` | `86.3%` | 11 | Digest-Verified Cache |
| `internal/sbom` | `84.6%` | 9 | CycloneDX Export |
| `internal/installplan` | `84.6%` | 13 | Immutable Plans |
| `internal/approval` | `84.0%` | 40 | Single-Use Approvals |
| `internal/schema` | `83.6%` | 13 | Bounded JSON Schema |
| `internal/runtimeexec` | `83.6%` | 16 | Unified Runtime |
| `internal/authorization` | `83.5%` | 9 | Auth Service |
| `internal/vuln` | `83.4%` | 12 | OSV Vulnerability Client |
| `internal/audit` | `83.2%` | 29 | Hash-Chained Journal |
| `internal/capabilitytoken` | `83.0%` | 20 | Scoped Bearer Tokens |
| `internal/tooltrust` | `82.4%` | 13 | Human Tool Trust |
| `internal/snapshot` | `81.8%` | 31 | `os.Root` Snapshots |
| `internal/depgraph` | `81.2%` | 19 | Dependency Graph |
| `internal/evidence` | `80.7%` | 12 | Signed Bundles |
| `internal/catalog` | `80.0%` | 11 | Tool Catalog |
| `internal/safefs` | `79.7%` | 11 | Atomic FS & Locks |
| `internal/installer` | `79.3%` | 14 | Mediated Installer |
| `internal/sandbox` | `75.3%` | 74 | Windows portable + stub (`*_linux.go` verified via `verify-linux.ps1`) |
| `internal/cli` | `68.6%` | 83 | Subcommand CLI (`cli_m08_*` tests) |
| `cmd/kernveil` | `0.0%` | 1 | Entry trampoline (`os.Exit(cli.Run(...))`) |
