# KERNVEIL Security Source Review (Mission 06)

**Mission:** 06 (Phase 06A Deep Source Audit)  
**Scope:** Full manual security code review across gateway, sandbox, runtimeexec, supply-chain/installer, cryptography, durable storage, and recovery packages prior to capability closure and qualification.  
**Result:** **6 new concrete defects identified (`D-06-01` .. `D-06-06`)**, zero silent bypasses left open in audited boundaries.

---

## 1. Boundary-by-Boundary Findings

### 1.1 MCP Gateway & Catalog (`internal/gateway`, `internal/catalog`, `internal/schema`)
- **Reviewed paths:** `handleClientMessage`, `handleToolCall`, `readUpstreamLoop`, `observeToolsList`, `publishCatalog`, `completePending`, `handleRequestTimeout`, `Schema.Compile`.
- **Finding `D-06-01` (HIGH):** In `internal/gateway/gateway.go` (`readUpstreamLoop`), handling `notifications/tools/list_changed` contained comment `// Mark any existing catalog binding stale until an explicit refresh.`, recorded audit event `TOOLS_LIST_CHANGED_OBSERVED`, and forwarded the notification to the client, **but never invalidated the live `catalog.Store` snapshot**. Consequently, subsequent `tools/call` requests in `GATEWAY` mode continued trusting the pre-notification snapshot until the client voluntarily issued `tools/list`.
  - **Planned Fix:** Add `Stale bool` & `Store.MarkStale()` in `internal/catalog`, invoke `g.cat.MarkStale()` upon receiving `notifications/tools/list_changed`, and fail closed in `handleToolCall` with `CATALOG_STALE` when `g.cfg.Mode == config.ModeGateway && snap.Stale` until a fresh complete `tools/list` response replaces the snapshot.
- **Verified Safe:** Server-initiated requests (`msg.IsRequest()` in `readUpstreamLoop`) are unconditionally denied (`SERVER_INITIATED_REQUEST_DENIED`) via non-blocking upstream queue (`upOutCh`) so bidirectional pipe deadlock cannot happen; `_meta.kernveil` stripping rejects malformed payloads cleanly before forwarding.

### 1.2 Installer & Confined Supply Chain (`internal/installer`, `internal/cli/supply.go`, `internal/installplan`)
- **Reviewed paths:** `Mediator.Apply`, `BuildSpec`, `SandboxOptions`, `runInstall` (`apply`).
- **Finding `D-06-02` (HIGH):**
  1. `BuildSpec` generated `npm ci --no-audit --no-fund --prefer-offline`. `--prefer-offline` is advisory only and permits `npm` to hit the network on cache misses rather than failing closed offline (`--offline`).
  2. `BuildSpec` generated `pip install --requirement ... --require-hashes --no-deps --only-binary=:all: ...` without `--no-index` (which is required so `pip` does not contact PyPI even when `--find-links` local wheelhouse is used).
  3. `BuildSpec` checked lexical `filepath.Rel(targetDir, inputPath)` and `os.Stat(inputPath)`, which does not catch an attacker swapping `InstallInput` inside `targetDir` with a symlink pointing to an out-of-tree file after planning.
  4. `installer.SandboxOptions` omitted `SnapshotDir` and `RecoveryDir`, so `Mediator.Apply` wired `WithAuthStores(...)` onto `HostContext` without calling `WithRecoveryStores(...)`.

### 1.3 Outbound Network Fetchers (`internal/registry`, `internal/artifact`, `internal/vuln`)
- **Reviewed paths:** `newHTTPFetcher`, `artifact.NewFetcher`, `vuln.NewOSVProvider`.
- **Finding `D-06-03` (HIGH):**
  1. None of the three outbound HTTP clients installed a `DialContext` SSRF / DNS-rebinding guard blocking resolved private, loopback, link-local (`169.254.0.0/16` metadata), CGNAT (`100.64.0.0/10`), multicast, or unspecified IP addresses when talking to configured public/custom HTTPS endpoints.
  2. `vuln.NewOSVProvider` created `&http.Client{Timeout: timeout}` without `tls.Config{MinVersion: tls.VersionTLS12}` or cross-origin `CheckRedirect` rejection.

### 1.4 Sandbox Environment & Seccomp / FD Hygiene (`internal/sandbox`, `internal/execution`)
- **Reviewed paths:** `profile.go`, `stage2_linux.go`, `seccomp_linux.go`, `handshake_linux.go`, `launcher_linux.go`, `hostcontext.go`, `execution.go`.
- **Finding `D-06-04` (MEDIUM-HIGH):** `dangerousEnv` (`internal/sandbox/profile.go`) and `blockedEnvPrefixes` (`internal/execution/execution.go`) omitted modern interpreter/package-manager/shell injection vectors including `ZDOTDIR`, `IFS`, `PROMPT_COMMAND`, `CDPATH`, `PYTHONUSERBASE`, `PYTHONINSPECT`, `PYTHONBREAKPOINT`, `PYTHONWARNINGS`, `NODE_EXTRA_CA_CERTS`, `PIP_CONFIG_FILE`, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `PIP_TRUSTED_HOST`, `NPM_CONFIG_SCRIPT_SHELL`, `NPM_CONFIG_IGNORE_SCRIPTS`, `NPM_CONFIG_REGISTRY`, `NPM_CONFIG_USERCONFIG`, `NPM_CONFIG_GLOBALCONFIG`, and `LD_AUDIT`/`DYLD_` gaps.
- **Finding `D-06-05` (MEDIUM-HIGH):** `deniedSyscallsV1` (`internal/sandbox/seccomp_linux.go`) omitted `io_uring_setup` (425), `io_uring_enter` (426), `io_uring_register` (427), and the modern filesystem mount API (`open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`), leaving avoidable kernel attack surface reachable under seccomp.
- **Finding `D-06-06` (MEDIUM):** `stage2()` (`internal/sandbox/stage2_linux.go`) closes descriptors `3..5` explicitly on completion but did not sweep stray open FDs (`>= 6`) inherited across `stage2` before `syscall.Exec`.

### 1.5 Cryptography, Audit, Safefs, Snapshot & Recovery (`internal/keyring`, `approval`, `audit`, `safefs`, `snapshot`, `recovery`)
- **Reviewed paths:** `safefs.go`, `audit.go`, `approval.go`, `snapshot.go`, `recovery.go`.
- **Observations (Satisfactory / Verified Strong):**
  - `safefs.WriteAtomicReplaceWithHooks` checks short writes, `Chmod(perm)`, `Sync()`, `Close()`, atomic `os.Rename`, and POSIX `SyncParentDir`.
  - `safefs.WriteExclusiveFile` uses `os.O_CREATE|os.O_EXCL|os.O_WRONLY` with `removeOnError=false` option for single-use tombstones so concurrent claims fail closed even across processes.
  - `safefs.RejectDuplicateJSONKeys` + `DisallowUnknownFields` + single-JSON-object EOF checks prevent ambiguous duplicate keys and trailing payloads across profile, approval, capability, checkpoint, and recovery manifests.
  - `snapshot` & `recovery` operate strictly inside `os.OpenRoot` (`ValidateSnapshotRoot` blocks `/`, drive roots, home dirs, symlinked roots, and overlaps with `storeDir` and `protectedDirs`).
