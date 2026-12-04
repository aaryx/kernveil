# KERNVEIL Quick Start

1. **Check version and platform posture:**
   ```bash
   kernveil version --json
   kernveil doctor --json
   ```
   - On supported `linux/amd64` hosts with Landlock ABI >= 3, seccomp, and namespaces, `confined_mode_ready` is `true`.
   - On Windows, macOS, and `linux/arm64`, `GATEWAY` and `MONITOR` mediation work natively; `CONFINED` requests intentionally fail closed (`exit 2`).

2. **Initialize default-deny policy config:**
   ```bash
   kernveil init --output kernveil.json
   kernveil policy validate --config kernveil.json
   ```

3. **Initialize cryptographic authority & session keys:**
   ```bash
   kernveil identity init --issuer ops-main --json
   kernveil identity init --issuer ops-cp --purpose audit_checkpoint --json
   kernveil identity init --issuer ops-ev --purpose evidence --json
   ```

4. **Wrap an MCP server cleanly (`GATEWAY` mode):**
   ```bash
   kernveil proxy --config kernveil.json -- <upstream-mcp-command> [args...]
   ```
   Add `--profile <sandbox-profile.json>` on supported Linux systems to combine MCP mediation with kernel filesystem/namespace/seccomp confinement.

5. **Inspect tamper-evident audit logs & export evidence:**
   ```bash
   kernveil audit verify --json
   kernveil audit checkpoint create --issuer ops-cp --out checkpoint.json --json
   kernveil evidence export --checkpoint checkpoint.json --issuer ops-ev --out ./evidence-bundle --json
   kernveil evidence verify --bundle ./evidence-bundle --json
   ```
