# KERNVEIL Engineering Pilot Guide (`M081-024`)

**Audience:** Security engineers, platform teams, and senior developers evaluating KERNVEIL (`v0.8.0-rc.x` pre-release) on internal engineering workstations or CI sandboxes prior to a future `v1.0.0` GA release.

> [!IMPORTANT]
> KERNVEIL has **not** completed an independent third-party security audit ([docs/security/external-review/README.md](../security/external-review/README.md)). Pilot deployments must operate in scoped, non-production workspaces with explicit off-host checkpoint backups and verified release signatures.

---

## 1. Choose the Correct Pilot Mode for Your Host

| Host OS / Architecture | Recommended Pilot Mode | What Is Enforced | What Is NOT Enforced |
|---|---|---|---|
| **`linux/amd64`** (Kernel `>= 5.19` with Landlock ABI >= 3, unprivileged userns enabled) | **`CONFINED` (`--profile`) + `GATEWAY`** | MCP protocol firewall, tool trust/schema checks, durable hash-chained audit, plus Linux namespaces, Landlock FS, `seccomp-bpf`, `no_new_privs`, `CapEff=0`, rlimits, and optional delegated cgroups v2 | Does not defend against host `root` compromise or Linux kernel exploits |
| **`windows/amd64` / `macOS` / `linux/arm64`** | **`GATEWAY` (portable MCP mediation)** | Fail-closed JSON-RPC parsing, `tools/list_changed` invalidation, tool-fingerprint trust, argument schema/constraints, approval gates, SSRF-guarded package checks, offline `pip`/`npm` mediation, hash-chained audit | **No OS kernel containment** for spawned MCP servers or child tools (`CONFINED` requests refuse with `exit 2`) |

Check host readiness before starting any pilot:
```bash
kernveil doctor --json
kernveil sandbox doctor --json
```

---

## 2. Step-by-Step Scoped Workstation Pilot

1. **Install Verified Binary Only:** Follow [docs/user-guides/installation.md](installation.md) and [docs/user-guides/verify-release.md](verify-release.md). Confirm `kernveil version --json` prints `build_status: "release"` (or commit SHA for source builds) and `runtime_ai_ml_deps: false`.
2. **Initialize Isolated Pilot State Directories Outside Project Roots:**
   Keep `.kernveil-audit`, `.kernveil-identity`, `.kernveil-approvals`, `.kernveil-sessions`, `.kernveil-snapshots`, `.kernveil-recovery`, and `.kernveil-trustroots` **outside** the agent's writable workspace directory (`ValidateHostContext` rejects overlap automatically on Linux confinement, and external storage protects audit/key stores everywhere).
3. **Initialize Policy & Keys (`default_action: "DENY"`):**
   ```bash
   kernveil init --output ~/.kernveil/pilot/kernveil.json
   kernveil identity init --identity-dir ~/.kernveil/pilot/identity --purpose capability --issuer pilot-admin --json
   kernveil identity init --identity-dir ~/.kernveil/pilot/identity --purpose audit_checkpoint --issuer pilot-cp --json
   kernveil identity init --identity-dir ~/.kernveil/pilot/identity --purpose evidence --issuer pilot-ev --json
   ```
4. **Enroll Only Exact Audited Tool Fingerprints:**
   Run `kernveil tools list --config kernveil.json -- <mcp-server>` first, inspect every tool schema and `kernveil-tool-fingerprint-v1` digest, then run `kernveil trust enroll` for explicitly approved tools only.
   - Set `"trust": {"required": true}` in `kernveil.json`.
   - Use `"effect": "REQUIRE_APPROVAL"` + `--approval-dir` for mutating or high-impact tools.
   - If using legacy MCP clients requiring `2024-11-05`, add it explicitly to `gateway.allowed_protocol_versions` (defaults are `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`).
5. **Pin Provenance Trust Roots with Signed Updater Keys (`D-081-03`):**
   Use `kernveil provenance root init --updater-pub <hex>` so subsequent trust-root rotations require verified `Ed25519ctx` update signatures via `kernveil provenance root update`.
6. **Take Workspace Snapshot Before Untrusted Edits & Export Checkpoints Off-Host:**
   ```bash
   kernveil snapshot create --root ./workspace --store ~/.kernveil/pilot/snapshots --json
   kernveil audit checkpoint create --audit ~/.kernveil/pilot/audit/audit.jsonl --identity-dir ~/.kernveil/pilot/identity --issuer pilot-cp --out ~/.kernveil/pilot/cp-latest.json
   ```
   Copy `cp-latest.json` off the agent workspace (CI artifact, read-only mount, or separate admin store) so tail truncation of local `audit.jsonl` remains detectable.

---

## 3. Pilot Exit / Escalation Criteria

Halt the pilot and inspect forensics (`kernveil incident inspect`, `kernveil evidence export`) immediately if any of the following occur:
- `kernveil audit verify` or `kernveil audit checkpoint verify` reports non-zero exit (`ExitIntegrityFailed`).
- Unexpected `TOOL_SCHEMA_DRIFT_DENIED`, `CATALOG_STALE`, or `TRUST_REVOKED` events appear in `audit.jsonl`.
- Unexplained `OUTCOME_UNKNOWN` recovery state appears in `.kernveil-recovery` (`RECOVERY_CONFLICT` requires manual diff inspection rather than retrying force-overwrites).
- Any upstream installer attempt lacks verified artifact digests or fails `SUPPLY_PROVENANCE_*` / `TYPOSQUAT_*` checks.
