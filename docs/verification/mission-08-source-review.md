# Mission 08 Security Source Review (`v0.8.0-rc.1`)

All security-critical packages underwent targeted Mission 08 differential & boundary source review (`differential-review`, `golang-concurrency`, `kernveil-go-security`, `kernveil-audit-integrity`, `kernveil-sandbox-engineering`):

| Subsystem / Package | Focus Area Audited | Outcome & Remediation |
|---|---|---|
| `internal/provenance` (`sigstore.go`, `trustroot.go`, `bundles.go`) | Rooted Fulcio + SCT + Rekor verification, anti-rollback TUF root updates, symlink-refusing atomic persistence, strict OIDC SAN/issuer/source-repo/workflow policy enforcement, SLSA & PEP 740 subject digest verification | Implemented & verified against real `v0.7.0-rc.1` bundles + negative tamper matrix (`ADR-0023`) |
| `internal/netguard` (`netguard.go`) & `registry`/`artifact`/`vuln` | SSRF / DNS-rebinding bypass vectors (IPv4-in-IPv6 `::/96`, NAT64 `64:ff9b::/96`, `0.0.0.0/8`, Teredo/6to4, `HTTP_PROXY` env var) | **Fixed `D-08-01`**: Rewrote `ValidateIP` with `net/netip.Addr.Unmap()` + zone check + full IANA special-purpose/transition CIDRs, pinned `Proxy: nil` on `NewHTTPTransport` |
| `internal/sandbox/hostcontext.go`, `internal/runtimeexec` | Protected-directory store isolation for new provenance trust roots | **Fixed `D-08-02`**: Added `TrustRootDir` & `WithTrustRootStore` to both read & write protected lists and snapshot exclusions |
| `internal/execution/execution.go`, `internal/sandbox/handshake_linux.go` | Subprocess reaper & context cancellation channel synchronization | **Fixed `D-08-03` & `D-08-04`**: Eliminated competing `<-waitDone` readers across context watcher, `Result()`, and `Shutdown()` via broadcast `exited chan struct{}` |
| `scripts/install/{install.sh,install.ps1}` | Installer default authentication, downgrade, and overwrite safety | Enforced `cosign verify-blob` / `gh attestation verify --signer-workflow ... --deny-self-hosted-runners` by default; isolated dev bypass to `--local-dir` |
| `internal/safefs`, `internal/checkpoint`, `internal/audit`, `internal/recovery`, `internal/sbom`, `internal/installer`, `internal/cache`, `internal/keyring`, `internal/cli` | Bounded JSON decoding, lock acquisition, history truncation/divergence, CycloneDX validation, offline cache verification, CLI exit codes | Verified via positive/negative boundary tests, fault hooks, and WSL2 Linux kernel suite |
