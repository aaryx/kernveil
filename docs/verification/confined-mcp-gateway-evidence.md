# Confined MCP Gateway Evidence (Mission 03.1)

**Mission:** 03.1  
**Status:** PASS (verified in `docker-desktop` WSL2 Linux `6.6.87.2-microsoft-standard-WSL2 x86_64`)  
**Scope:** Real end-to-end MCP JSON-RPC 2.0 gateway mediation over a kernel-confined upstream MCP child process via `internal/runtimeexec` and `internal/sandbox.StartConfined`.

---

## 1. Test Fixture & Topology

- **Upstream fixture:** `testdata/confinedmcp/main.go` compiled to standalone ELF Linux/amd64 binary (`.artifacts/linux-bin/confinedmcp`).
- **Gateway owner:** Host/supervisor `kernveil` process (or `gateway.Server` in `tests/integration/confined_mcp_linux_test.go`), owning:
  - Single shared `*audit.Journal` (`audit_log_path`) passed into `runtimeexec.Start` (`sandbox.Request.AuditJournal`) and `gateway.Server` to prevent dual-handle sequence collisions (`D-031-04` fix).
  - Persistent tool trust store (`tool_trust_path`) and session record store (`--state-dir`).
  - Default-deny capability firewall and JSON Schema argument validator.
- **Confined child boundary:**
  - `StartConfined` launches stage-2 helper (`os.Executable()` + `__kernveil-stage2`) under `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS`.
  - Stage 2 sets `PR_SET_NO_NEW_PRIVS`, drops capabilities, closes inherited extra FDs (`3..5`), installs `seccomp-bpf` (`KillProcess` / `Errno(EPERM)`), enforces Landlock ABI `3` ruleset (`read_roots`, `write_roots`, `exec_roots`, exact `read_files`/`write_files`), verifies `/proc/self/status` + mounts, writes attested `BoundaryEvidence` (`SessionID`, `ProfileDigest`, `Executable`, `Uid`, `SeccompDenied`, `Namespaces`), and transitions via `syscall.Exec` into `confinedmcp`.
  - Supervisor validates `BoundaryEvidence` and `/proc/<pid>/status` + namespaces via `attestBoundary` before returning `ConfinedProcess` to `gateway`.

---

## 2. Automated Integration Evidence (`TestConfinedMCPGateway_EndToEnd`)

Executed in `docker-desktop` WSL2 Linux (`6.6.87.2-microsoft-standard-WSL2`):

```text
KERNVEIL_CONFINEDMCP_BIN=/mnt/host/d/Project/KERNVEIL/.artifacts/linux-bin/confinedmcp \
  ./.artifacts/linux-bin/integration.test -test.v -test.run TestConfinedMCPGateway_EndToEnd -test.count=1
```

Observed result:
- `=== RUN   TestConfinedMCPGateway_EndToEnd`
- `--- PASS: TestConfinedMCPGateway_EndToEnd (0.15s)`
- Verified behaviors inside the live confined gateway run:
  1. `initialize` + `tools/list` succeeded over confined stdio (`4` tools discovered).
  2. Allowed tool (`probe_read` inside `ws`) returned `SAFE_WS_DATA`.
  3. Kernel read denial (`probe_read` on host `sentinel.txt` outside `read_roots`) denied by kernel (`EACCES`) — `SYNTHETIC_HOST_SECRET` never exposed.
  4. Kernel write denial (`probe_write` outside `write_roots`) denied by kernel (`EACCES`).
  5. Network isolation (`probe_net` dialing host loopback TCP listener) failed with zero TCP accept on host listener (`dialedHost == false`).
  6. Ambient environment secret (`KERNVEIL_TEST_SECRET`) stripped (`probe_env` saw only allowlisted `PATH`/`TMPDIR`/`HOME`).
  7. Gateway policy/trust denial (`shell_exec`) blocked in supervisor without dispatching to upstream child.
  8. Clean stdin EOF teardown verified exit status `0`, valid sequential hash-chained audit log (`audit.Verify`), and persisted session evidence.

---

## 3. Live `kernveil` CLI Acceptance Evidence (`proxy --profile` / `tools list --profile`)

Executed via `kernveil` Linux/amd64 CLI binary inside `docker-desktop` WSL2:

```json
{
  "sandbox_doctor_abi": 3,
  "tools_list_confined_count": 4,
  "proxy_confined_exit": 0,
  "audit_valid": true,
  "audit_records": 11,
  "session_count": 2,
  "status": "PASS"
}
```

Commands exercised sequentially against shared `/tmp/kv-cli-ac/state` and `/tmp/kv-cli-ac/audit/audit.jsonl`:
1. `kernveil sandbox doctor --json` -> `confined_supported: true`, `landlock_abi: 3`.
2. `kernveil sandbox init` -> `kernveil sandbox validate --profile ... --audit ... --state-dir ... --json` -> `valid: true`.
3. `kernveil tools list --config ... --profile ... --state-dir ... --json -- confinedmcp` -> `4` tools returned; audit chain written cleanly.
4. `kernveil proxy --config ... --profile ... --state-dir ... -- confinedmcp` -> stderr logged `execution=CONFINED`; interactive JSON-RPC `initialize`, allowed `probe_read`, kernel-blocked `probe_read` (`permission denied` on `sentinel.txt`), policy-blocked `shell_exec` (`-32003`), clean stdin close exit `0`.
5. `kernveil audit verify --audit ... --json` -> `valid: true`, `record_count: 11`.
6. `kernveil session list --state-dir ... --json` -> `count: 2` (`tools` + `proxy` sessions recorded with boundary evidence).

---

## 4. Portable Fail-Closed Contract

- Running `kernveil proxy --profile ...` or `kernveil tools list --profile ...` on Windows (`GOOS=windows`) or any host where `sandbox.CheckSupported()` fails refuses immediately before dispatch with `ExitUsageOrConfig` (`2`) and never downgrades silently to `ModeUnconfined`.
- Covered by `internal/cli/cli_sandbox_test.go` (`TestCLI_SandboxSubcommandsAndFailClosedProxyInstall`) and verified by mutation test `M031-06` (`CAUGHT (KILLED)`).
