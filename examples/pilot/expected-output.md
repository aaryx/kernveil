# Expected Pilot Verification Outputs

Compare your local pilot run against these deterministic expected contracts:

1. **`kernveil policy validate --config examples/pilot/kernveil.pilot.json --json`**
   - Exits `0` with `"valid": true`, `"default_action": "DENY"`.

2. **`kernveil tools list --config examples/pilot/kernveil.pilot.json --json -- ./bin/mockmcp`**
   - Exits `0`; discovers `fs_read` and `shell_exec` without invoking either tool; writes a hash-chained `tools/list` observation event cleanly.

3. **Mediated `tools/call` Decisions inside `kernveil proxy`**
   - `fs_read` on `{"path": "./workspace/readme.md"}` (after `fs_read` fingerprint enrolled in `.kernveil-pilot/trust.json`): **ALLOWED** and forwarded cleanly to `mockmcp`.
   - `fs_read` on `{"path": ".env"}`: **DENIED (`-32003`)** (`deny-env-secret-read` beats `allow-trusted-workspace-read` monotonically).
   - `shell_exec` on `{"cmd": "id"}`: **DENIED (`-32003`)** (default-deny + untrusted tool fingerprint).

4. **`kernveil audit verify --audit .kernveil-pilot/audit.jsonl --json`**
   - Exits `0` (`"valid": true`, monotonic `sequence` `1..N`, non-zero SHA-256 `head_hash`) and prints the explicit trust-limit notice requiring external checkpoints to detect host-disk truncation.
