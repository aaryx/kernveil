---
name: kernveil-go-security
description: "Design and review Go security boundaries: secure os/exec subprocess execution, os.Root/openat2 filesystem safety, DNS-rebinding/SSRF-safe networking, Go cryptography hygiene, and secret/error redaction."
metadata:
  version: "1.0.0"
  domains: "A C D F G"
---

# kernveil-go-security

## Purpose and Scope

Provide concrete Go-specific security engineering guidance across subprocess execution, filesystem access, network egress/HTTP clients, cryptographic standard-library usage, and secret/error handling. This skill selects no Mission 00 dependencies and does not substitute Go userspace checks for kernel isolation (`kernveil-sandbox-engineering`).

## Activation Triggers

Use when:
- Writing or reviewing Go code using `os/exec`, `os`, `os.Root`, `path/filepath`, `net`, `net/http`, `crypto/*`, `encoding/json`, or `unsafe`.
- Auditing Go trust boundaries for command injection, argument/option injection, path traversal, symlink TOCTOU, SSRF, DNS rebinding, TLS misconfiguration, or credential leakage.

Do not use for:
- General Go concurrency/channel patterns (use `golang-concurrency`) or context cancellation ownership (use `golang-context`).
- Linux kernel primitive configuration (Landlock, seccomp, namespaces, cgroups — use `kernveil-sandbox-engineering`).

## Engineering Guidance

### 1. Secure Subprocess Execution (`os/exec`)
- **Never invoke a shell (`sh -c`, `cmd /C`, `powershell -Command`)** with untrusted or interpolated data. Always pass a resolved absolute executable path and explicit `argv` slice.
- **Prevent option injection:** when passing untrusted filenames or identifiers to CLI tools, terminate flags with `--` (where supported) and validate/reject leading `-` where `--` is unsupported.
- **Avoid `exec.LookPath` surprises:** do not rely on ambient `PATH` or current-directory resolution; resolve executables against an explicit trusted directory allowlist and verify ownership/permissions.
- **Explicit environment allowlist:** construct `cmd.Env` from an explicit minimal allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`) rather than inheriting `os.Environ()`. Strip dangerous loader/runtime vars (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `GCONV_PATH`, `HTTP_PROXY`/`HTTPS_PROXY` unless explicitly configured).
- **Explicit working directory and FD hygiene:** set `cmd.Dir` explicitly; avoid leaking parent descriptors via `cmd.ExtraFiles`; rely on `O_CLOEXEC` (default for Go `os.Open`) and verify any raw syscalls set `O_CLOEXEC`.
- **Bounded output & reaping:** never buffer unbounded child `Stdout`/`Stderr` into memory (`io.LimitReader` / capped ring buffer); set `cmd.Cancel` and `cmd.WaitDelay` (Go 1.20+); always call `cmd.Wait()` on every path where `cmd.Start()` succeeded; on Linux, use process-group termination (`SysProcAttr{Setpgid: true}` + negative-PGID kill) and remember `exec.CommandContext` alone does not kill grandchildren.

### 2. Traversal-Resistant Filesystem Access
- **Lexical path checks are advisory only, never containment.** `filepath.Clean` + `strings.HasPrefix` fails on symlinks, sibling-prefix collisions (`/app` vs `/app-evil`), Windows drive/UNC/device paths, and TOCTOU swaps between `EvalSymlinks` and `os.Open`.
- **Use retained directory handles (`os.Root` in Go 1.24+, or Linux `openat2` with `RESOLVE_BENEATH`/`RESOLVE_NO_MAGICLINKS`)** for bounded operations under an allowed root. Verify exact Go toolchain and OS semantics before relying on them.
- **Validate object types on opened file descriptors (`fstat`):** reject unexpected FIFOs (which block `open` unless `O_NONBLOCK`), Unix sockets, and block/char device nodes; check `O_NOFOLLOW` where symlinks are forbidden.
- **Safe file creation & permissions:** create sensitive files (keys, audit journals, configs, preimages) with restrictive mode `0600` (dirs `0700`) at creation time (`os.OpenFile` with `O_CREATE|O_EXCL`), never `WriteFile(..., 0644)` followed by `Chmod` (race window).
- **Archive extraction safety:** bound total uncompressed bytes, file count, path depth, and compression ratio; reject absolute paths, `..`, symlinks/hardlinks escaping destination, and special device entries before writing bytes.

### 3. Network, HTTP, TLS, and Anti-SSRF / DNS-Rebinding Defenses
- **Never use `http.DefaultClient` or `http.DefaultTransport`:** configure explicit `Timeout`, `DialContext` timeout, `TLSHandshakeTimeout`, `ResponseHeaderTimeout`, `IdleConnTimeout`, `MaxIdleConns`, `MaxIdleConnsPerHost`, and `MaxResponseHeaderBytes`.
- **Defend against DNS rebinding at dial time:** resolving DNS first, checking the IP, and then dialing by hostname has a TOCTOU DNS-rebinding flaw. Enforce IP allow/deny rules inside `net.Dialer.Control` (post-resolution, pre-connect socket callback) on the exact dialed `netip.Addr`, unmapping IPv4-mapped IPv6 (`addr.Unmap()`) before checking loopback, link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata (`169.254.169.254`, `fd00:ec2::254`), private RFC1918/ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), multicast, and unspecified (`0.0.0.0`, `::`).
- **Recheck redirects and disable surprise proxying:** configure `CheckRedirect` to enforce hop limits, scheme restrictions (`https` only unless explicitly permitted), and host/IP policy on every redirect target, and strip `Authorization`/`Cookie` headers across origins; configure `Proxy` explicitly rather than blindly inheriting `http.ProxyFromEnvironment` when policy controls egress.
- **TLS hygiene:** enforce `MinVersion: tls.VersionTLS12` (prefer 1.3); never set `InsecureSkipVerify: true` in production code.
- **Bound inbound & outbound parsing:** wrap response/request bodies in `http.MaxBytesReader` / `io.LimitReader`; bound gzip/deflate decompression; bound JSON size and nesting depth; reject unknown fields (`DisallowUnknownFields`) and trailing tokens on security-sensitive JSON.

### 4. Go Cryptography, Memory, and Secret Hygiene
- Use `crypto/rand` exclusively for keys, nonces, tokens, and session IDs — never `math/rand` or `math/rand/v2`.
- Use `crypto/subtle.ConstantTimeCompare` or `hmac.Equal` for MAC/token/digest comparisons at auth boundaries.
- Use vetted standard-library primitives (`crypto/sha256`, `crypto/ed25519`, `crypto/aes`+GCM, `crypto/hmac`, `crypto/hkdf` where available) — never design custom ciphers, hash constructions, or non-AEAD encryption.
- Avoid `unsafe` and `cgo` unless strictly required by an OS interface and justified by a documented security review.
- **Error and secret redaction:** use `%w` internally and redact/translate at external boundaries (`%v` or structured public error codes); never log bearer tokens, private keys, raw env maps, or full untrusted payloads without redaction and control-character sanitization.

## Security Invariants

- Mandatory enforcement fails closed on any validation, resolution, dial-control, TLS, or exec error.
- Go userspace checks (path validation, HTTP proxy rules, argv checks) are defense-in-depth; they never replace OS-level process/filesystem/network containment (`kernveil-sandbox-engineering`).
- Authorization is deterministic and default-deny; no runtime ML/LLM dependency is permitted.

## Common Implementation Mistakes

| Mistake | Why It Fails | Remediation |
|---|---|---|
| `strings.HasPrefix(filepath.Clean(p), root)` | Bypassed by `/root-evil` sibling prefix and symlinks/TOCTOU | Use `os.Root` / `openat2` retained handles + OS sandbox |
| Checking `net.LookupIP(host)` before `http.Get(url)` | DNS rebinding swaps IP between check and connect; redirects bypass check | Enforce IP classification in `net.Dialer.Control` + strict `CheckRedirect` |
| Checking IPv4 private ranges without `addr.Unmap()` | `::ffff:169.254.169.254` bypasses naive IPv4-only blocklists | Normalize with `netip.Addr.Unmap()` and classify both v4 and v6 |
| `exec.CommandContext` without process group kill | Grandchildren survive context cancellation and keep pipes open | Set `Setpgid: true`, custom `Cancel` killing `-pgid`, and `WaitDelay` |
| `json.NewDecoder` without size/depth/trailing checks | Unbounded memory allocation, duplicate keys, trailing garbage | Cap with `io.LimitReader`, bound nesting depth, check EOF after decode |
| `os.WriteFile(secretPath, b, 0644)` then `Chmod(0600)` | World-readable window between create and chmod | Open with `O_CREATE|O_EXCL|O_WRONLY` and mode `0600` directly |

## Required Verification Procedures

1. Table-driven negative tests for path traversal, sibling-prefix, symlink swap, option injection (`-flag`), and invalid UTF-8/NUL inputs.
2. Deterministic `httptest` + custom `DialContext` tests proving loopback/metadata/IPv4-mapped-IPv6/redirect bypass attempts fail closed.
3. Subprocess lifecycle tests verifying environment scrubbing, output truncation/bounding, and process-tree cleanup on timeout/cancel.
4. Static analysis (`go vet`, `gosec`, `govulncheck`) and `-race` tests where supported.

## Explicit Limitations

- Go garbage collection does not guarantee prompt zeroization of secrets copied across heap/stack moves; minimize secret lifetime and exposure surface.
- `os.Root` and `Dialer.Control` enforce boundaries only for Go code using them; arbitrary child processes require kernel containment (`kernveil-sandbox-engineering`).
- Pre-00.1 does not select specific third-party Go libraries or toolchain versions.

## Authoritative References

- [Go Security Documentation](https://go.dev/doc/security/)
- [Traversal-Resistant File APIs (`os.Root`)](https://go.dev/blog/osroot)
- [pkg.go.dev/os/exec](https://pkg.go.dev/os/exec)
- [pkg.go.dev/net/http](https://pkg.go.dev/net/http)
- [pkg.go.dev/crypto](https://pkg.go.dev/crypto)
- [securego/gosec](https://github.com/securego/gosec)

## Acceptance Criteria

- Every Go subprocess, file open, network dial, parser, and cryptographic primitive enforces explicit bounds and fails closed on error.
- Positive and negative unit/integration tests verify bypass resistance for every handled trust boundary.
- Advisory userspace checks are explicitly distinguished from OS-level containment in code and documentation.
