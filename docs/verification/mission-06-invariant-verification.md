# KERNVEIL Security Invariant Verification Map (Mission 06)

This document maps each invariant in `docs/security/security-invariant-registry.md` to concrete test functions and empirical verification mechanisms.

| Invariant | Verification Targets | Test Strategy |
|---|---|---|
| **INV-01** | `internal/policy`, `internal/config`, `internal/supplypolicy` | Default-deny precedence, unknown-field/duplicate-key rejection, `Eval`/`EvaluateGraph` fail-closed tests |
| **INV-02** | `internal/gateway`, `internal/sandbox`, `internal/installer`, `internal/recovery` | Pre-dispatch audit failure aborts upstream call, confined launch, installer apply, and recovery apply |
| **INV-03** | `internal/audit`, `internal/checkpoint`, `internal/evidence`, `internal/safefs` | Recursive secret redaction, chain tamper detection, Ed25519ctx signature tamper, crash fault hooks |
| **INV-04** | `internal/gateway`, `internal/catalog`, `internal/capability`, `internal/schema` | Server-initiated request denial, unsupported schema keyword denial, schema drift denial, `list_changed` catalog staleness (`CATALOG_STALE`) |
| **INV-05** | `internal/keyring`, `internal/capabilitytoken`, `internal/approval`, `internal/authorization` | Expired/tampered token denial, action-digest mismatch, self-approval denial, multi-process `O_EXCL` race (`TestClaimSingleUseCrossProcessOnceOnly`) |
| **INV-06** | `internal/sandbox`, `internal/runtimeexec` | Linux real kernel suite: `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`, 6 NS isolation, Landlock denial, `HostContext` store/home rejection, cgroup v2 aggregate limits |
| **INV-07** | `internal/sandbox`, `internal/execution` | Environment allowlist drops secrets, `env_fixed` wins, `dangerousEnv` / `blockedEnvPrefixes` strip `LD_*`, `PYTHON*`, `PIP_*`, `NPM_CONFIG_*`, `ZDOTDIR`, `IFS`, `WSL_INTEROP` |
| **INV-08** | `internal/installer`, `internal/installplan`, `internal/artifact` | `--require-hashes --no-index --only-binary=:all:`, `npm ci --offline --ignore-scripts`, symlink escape block, plan-digest/input-digest tamper rejection, real confined `pip` & `npm` tests |
| **INV-09** | `internal/netguard`, `internal/registry`, `internal/artifact`, `internal/vuln` | Cross-origin redirect denial, HTTPS enforcement, DNS/IP literal SSRF blocking (`127.0.0.1`, `10/8`, `169.254.169.254`, `100.64/10`, `::1`), size bounds |
| **INV-10** | `internal/snapshot`, `internal/recovery` | `os.Root` containment, symlink/hardlink rejection, preimage/postimage conflict detection, crash recovery & `OUTCOME_UNKNOWN` verification |
