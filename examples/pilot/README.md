# KERNVEIL Opt-In Controlled Pilot Package

**Scope:** Controlled, zero-telemetry engineering pilot for teams evaluating `KERNVEIL` (`v0.8.0-rc.2` / Mission 09) against a deterministic synthetic upstream MCP server (`testdata/mockmcp`) before internal rollout.  
**Privacy & Telemetry Notice:** KERNVEIL contains **zero** outbound telemetry, crash-reporting, analytics, or update phone-home hooks. All state, audit journals, and diagnostics remain strictly on the host until the operator explicitly exports a sanitized archive.

---

## Included Artifacts

| File | Purpose |
|---|---|
| [kernveil.pilot.json](kernveil.pilot.json) | Strict default-deny configuration (`trust.required: true`, allowlisted synthetic `fs_read` rule, `.env` explicit deny) |
| [expected-output.md](expected-output.md) | Expected CLI, JSON-RPC `-32003` denial, and `audit verify --json` outputs |
| [diagnostics-guide.md](diagnostics-guide.md) | Sanitized diagnostics collection steps and structured pilot feedback checklist |

---

## Pilot Execution Steps

1. **Verify host posture:**
   ```bash
   kernveil version --json
   kernveil doctor --json
   kernveil sandbox doctor --json
   ```
2. **Build binaries from source (or install signed pre-release per `docs/user-guides/verify-release.md`):**
   ```bash
   go build -o ./bin/kernveil ./cmd/kernveil
   go build -o ./bin/mockmcp ./testdata/mockmcp
   ```
3. **Validate pilot configuration & run discovery:**
   ```bash
   ./bin/kernveil policy validate --config examples/pilot/kernveil.pilot.json --json
   ./bin/kernveil tools list --config examples/pilot/kernveil.pilot.json --json -- ./bin/mockmcp
   ```
4. **Enroll the audited `fs_read` fingerprint only (leave `shell_exec` untrusted & denied):**
   Copy the SHA-256 fingerprint reported by `tools list` for `fs_read`, then run:
   ```bash
   ./bin/kernveil trust enroll --trust .kernveil-pilot/trust.json --server pilot-mockmcp --tool fs_read --fingerprint <SHA256_HEX>
   ```
5. **Run mediated proxy & verify audit integrity:**
   Compare results against [expected-output.md](expected-output.md), then verify the journal:
   ```bash
   ./bin/kernveil audit verify --audit .kernveil-pilot/audit.jsonl --json
   ```

---

## Clean Uninstall & Complete State Removal

1. If installed via `scripts/install/install.{sh,ps1}`:
   - POSIX: `sh scripts/install/install.sh --uninstall`
   - Windows: `powershell -NoProfile -File scripts\install\install.ps1 -Uninstall`
2. Remove temporary pilot artifacts cleanly (only removes pilot directories):
   ```bash
   rm -rf .kernveil-pilot ./bin/kernveil ./bin/mockmcp
   ```
   (On Windows PowerShell: `Remove-Item -Recurse -Force .kernveil-pilot, .\bin -ErrorAction SilentlyContinue`.)
