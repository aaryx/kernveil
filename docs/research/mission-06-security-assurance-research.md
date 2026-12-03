# KERNVEIL Mission 06 Authoritative Security Assurance Research

**Research Date:** 2026-12-03  
**Scope:** MCP Protocol Revision & Transports, Linux Kernel Containment (Landlock / seccomp-bpf / cgroups v2), Python & npm Secure Installers, Cryptographic Provenance (PEP 740 / Sigstore / SLSA v1.x), Go Reliability & Tooling, Security Scanners.  
**Policy Rule:** Research documents inform architecture and threat modeling only; cited standards compliance is never claimed from partial implementation.

---

## 1. MCP Protocol & Transport Security

- **Specification Baseline (`2026-07-28` revision on `modelcontextprotocol.io/specification/`):**
  - Core stdio JSON-RPC 2.0 remains newline-delimited UTF-8 JSON with pure `stdout` framing, strict `initialize` -> `notifications/initialized` ordering, opaque `tools/list` cursor pagination, and zero implicit authority from server annotations (`readOnlyHint`, descriptions).
  - The `2026-07-28` Streamable HTTP revision transitioned from sessionful HTTP+SSE (`Mcp-Session-Id` + separate `GET` stream from `2025-03-26`) toward per-request stateless `POST` JSON/SSE interactions carrying metadata headers/`_meta`.
  - **KERNVEIL Scope Decision:** Keep stdio (`internal/protocol`, `internal/gateway`) strictly compliant and fail-closed; evaluate Streamable HTTP as an explicitly deferred ADR unless an authenticated loopback-only listener with strict `Origin`/`Host` validation and out-of-band principal binding can be completed without weakening stdio guarantees (`M06-024`).

---

## 2. Linux Kernel Enforcement (`6.6+` / Landlock / seccomp-bpf / cgroups v2)

- **Landlock LSM (`docs.kernel.org/userspace-api/landlock.html`):** Unprivileged, stackable FS + net restrictions requiring `PR_SET_NO_NEW_PRIVS` prior to `landlock_restrict_self`. ABI v1 adds FS read/write/exec, ABI v2 adds `REFER`, ABI v3 adds `TRUNCATE` (measured ABI 3 on host `docker-desktop` WSL2 `6.6.87.2-microsoft-standard-WSL2`). Existing open file descriptors before `restrict_self` retain access (`CloseOnExec` + FD sweep required).
- **seccomp-bpf (`docs.kernel.org/userspace-api/seccomp_filter.html`):** Requires verifying `AUDIT_ARCH_*` first to prevent 32-bit/x32 compat syscall number confusion. Cannot dereference user pointers cleanly without TOCTOU races.
- **cgroups v2 (`docs.kernel.org/admin-guide/cgroup-v2.html`):** Unified controller hierarchy supporting hard memory ceiling (`memory.max`, `memory.swap.max=0`), fork-bomb prevention (`pids.max`), CPU bandwidth (`cpu.max`), and atomic descendant teardown (`cgroup.kill` on Linux `5.14+`). Requires delegated writable subtree (`cgroup.controllers`, `cgroup.subtree_control`) — distinct from per-process `setrlimit` (`RLIMIT_AS`, `RLIMIT_NPROC`, etc.).

---

## 3. Python (`pip`) & Node (`npm`) Secure Installation Mechanics

- **Python (`pip.pypa.io/en/stable/topics/secure-installs/`):**
  - Mandatory offline hash-pinned flags: `--require-hashes --no-index --only-binary :all: --find-links <verified-artifact-dir> -r <requirements.txt>`.
  - Refusing source distributions (`--only-binary :all:`) eliminates arbitrary build-time `setup.py` / PEP 517 backend code execution.
  - PyPI **PEP 740** (`GET /integrity/<project>/<version>/<filename>/provenance`, `Accept: application/vnd.pypi.integrity.v1+json`) defines `attestation_bundles[].{publisher, attestations[]}` wrapping in-toto v1 Statements and `publish/v1` or `slsa.dev/provenance/v1` predicates with Sigstore X.509 certificates.
- **npm (`docs.npmjs.com/cli/npm-ci/` & `generating-provenance-statements/`):**
  - `npm ci --offline --ignore-scripts --cache <verified-cache-dir>` prevents lifecycle script RCE (`preinstall`/`install`/`postinstall`) and mutating lockfiles, verifying `package-lock.json` SRI (`sha512-...`) against tarballs.
  - Note honest distinction: `npm ci` reads tarball bytes from `--cache` / resolved URLs per `package-lock.json`; verified artifact pre-staging plus `--offline --ignore-scripts` and network-disabled namespace (`CLONE_NEWNET`) ensure zero external network resolution or script execution.

---

## 4. Cryptographic Provenance (`sigstore-go`, `cosign`, `in-toto`, `SLSA v1.x`)

- **`github.com/sigstore/sigstore-go` (`v1.4.1`) & `github.com/sigstore/cosign` (`v3.1.6`):**
  - Go-native verification parses Sigstore protobuf bundles (`dsseEnvelope` / `messageSignature`, Fulcio cert chain, Rekor v1/v2 transparency log entries + SET/inclusion proofs) against a trusted TUF root, checking in-toto `subject[].digest` AND Fulcio OIDC certificate SAN + issuer (`--certificate-identity`, `--certificate-oidc-issuer`).
  - **Architectural Tradeoff:** Adding `sigstore-go` pulls protobuf, `go-tuf`, Fulcio/Rekor transitive modules into `go.mod`. Alternatively, KERNVEIL can support: (1) local keyed Ed25519 `in-toto` v1 + SLSA v1.x verification natively in pure stdlib (supporting signed in-toto DSSE/canonical statements + digest/builder/repo identity pinning), and/or (2) an explicit opt-in verified `cosign` binary adapter or `sigstore-go` module decision (`M06-021`). Key guarantee: unsupported transparency verification fails closed (`ErrProvenanceUnsupported`) rather than forging verification claims.

---

## 5. Static Analysis, Secret Scanning & Workflow Tooling Versions (2026)

- **`golang/go` (`1.27.4` locally installed):** Supports stdlib `os.Root`, `-race`, `testing.F` native fuzzing, `go test -cover`, and `go tool covdata` multi-process integration coverage (`M06-028`).
- **`golang/vuln` (`govulncheck`):** Installed locally in `.tools/bin/govulncheck.exe`; CI uses `v1.10.0`.
- **`securego/gosec` (`v2.30.0`):** Updated for Go `1.27` AST/SSA analysis (older `v2.21.4` failed on Go `1.27` in Mission 02).
- **`gitleaks/gitleaks` / `gitleaks-action` (`v3.0.0`) & `rhysd/actionlint` (`v1.7.12`):** Node 24 compatible CI secret scanning and GitHub Actions workflow validation (`M06-025`).

---

## 6. Standards Alignment References

- **NIST SP 800-207 (Zero Trust Architecture):** Policy decision point / policy enforcement point separation (`policy`/`authorization` vs `gateway`/`installer`/`runtimeexec`), no implicit network/host trust, per-request evaluation.
- **NIST SSDF (SP 800-218) & OWASP ASVS:** Input bounds, canonical serialization, least privilege, reproducible builds/verifiers, cryptographic separation; cited purely as design references, **not** third-party certification.
