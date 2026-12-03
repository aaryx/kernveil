# KERNVEIL Mission 06 Defect Remediation Evidence

**Mission:** 06 (Phase 06A Remediation)  
**Workflow Applied:** Strict Test-Driven Development (`RED` failing regression test -> minimal root-cause fix -> `GREEN` verification).

---

| Defect ID | Failing Test (`RED`) | Root Cause Fixed | Fix Files |
|---|---|---|---|
| **D-06-01** | `TestGateway_ToolsListChangedInvalidatesCatalogFailClosed` (`internal/gateway/gateway_m06_test.go`) | Added `Snapshot.Stale` + `Store.MarkStale()`; enforced `CATALOG_STALE` denial in `GATEWAY` mode until explicit `tools/list` refresh | `internal/catalog/catalog.go`, `internal/gateway/gateway.go` |
| **D-06-02** | `TestBuildSpec_StrictOfflineAndNoSymlinkSwap` (`internal/installer/installer_m06_test.go`) | `--offline` (replaced `--prefer-offline`), `--no-index` on `pip`, `os.Lstat` + `EvalSymlinks` symlink-swap check, `SpecOptions`, `WithRecoveryStores` wiring | `internal/installer/installer.go` |
| **D-06-03** | `TestValidateIP_SSRFMatrix`, `TestSafeDialContext_BlocksPrivateLiterals` (`internal/netguard/netguard_test.go`) | Shared `netguard` DNS-rebinding & private/link-local/loopback/CGNAT `DialContext` + TLS 1.2 + OSV redirect lock | `internal/netguard/netguard.go`, `internal/registry/registry.go`, `internal/artifact/artifact.go`, `internal/vuln/vuln.go` |
| **D-06-04** | `TestProfileEnvironment_BlocksExtendedInjectionVars` (`internal/sandbox/profile_m06_test.go`) | Expanded `dangerousEnv` & `blockedEnvPrefixes` with `PIP_*`, `NPM_CONFIG_*`, `NODE_EXTRA_CA_CERTS`, `PYTHON*`, `ZDOTDIR`, `IFS`, `PROMPT_COMMAND`, `CDPATH`, `HOSTALIASES`, `WSLENV` | `internal/sandbox/profile.go`, `internal/execution/execution.go` |
| **D-06-05** | Linux kernel seccomp verification (`internal/sandbox`) | Blocked `io_uring_{setup,enter,register}` and `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr` | `internal/sandbox/seccomp_linux.go` |
| **D-06-06** | Linux kernel sandbox handshake verification (`internal/sandbox`) | Closed inherited stray file descriptors `>= 6` inside `stage2()` via `/proc/self/fd` before Landlock & `syscall.Exec` | `internal/sandbox/stage2_linux.go` |
