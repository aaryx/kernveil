# KERNVEIL Trust Boundaries (Mission 00)

## Trust Boundary Diagram

```text
+-----------------------------------------------------------------------------+
|  UNTRUSTED ZONE A: Autonomous Coding Agent (MCP Client)                     |
|  - Untrusted prompts, tool call arguments, package names, JSON-RPC framing  |
+-------------------------------------+---------------------------------------+
                                      | TB-1: Client stdio (stdin/stdout)
                                      v
+-----------------------------------------------------------------------------+
|  TRUSTED COMPUTING BASE (TCB): KERNVEIL Process (GATEWAY Mode)              |
|                                                                             |
|  [Config & Policy Loader] --(TB-2: Operator Config)--> [Policy Engine]      |
|         |                                                | (Default-Deny,   |
|         v                                                |  Deny Precedence)|
|  [MCP Protocol Framer] <---> [Gateway Mediator] <--------+                  |
|   - Max bytes / depth         - Tool identity (server+name)                 |
|   - Duplicate-key reject      - Schema fingerprint & drift                  |
|   - Correlation table         - Pre-dispatch Audit Gate                     |
|         |                             |                                     |
|         |                             v (TB-3: Local Storage)               |
|         |                      [Audit Journal] (SHA-256 chain + fsync)      |
|         |                                                                   |
|  [Supply-Chain Gatekeeper] --------> (TB-5: Outbound HTTPS to PyPI / npm)   |
+---------+-------------------------------------------------------------------+
          | TB-4: Mediated Upstream Subprocess stdio + env/cwd
          v
+-----------------------------------------------------------------------------+
|  SEMI-TRUSTED / POTENTIALLY COMPROMISED: Upstream MCP Server Process        |
|  - Untrusted tool descriptions/annotations, schema drift, arbitrary code    |
|  - NOTE: NOT OS-sandboxed in Mission 00 GATEWAY mode (host user privileges) |
+-----------------------------------------------------------------------------+
```

## Boundary Definitions

1. **TB-1 (Agent Client -> Gateway `stdin`/`stdout`):** Untrusted JSON-RPC 2.0 frames. Gateway enforces line/byte bounds, JSON depth/duplicate-key rejection, strict lifecycle state (`initialize` -> `notifications/initialized`), and independent request ID correlation.
2. **TB-2 (Operator Config -> TCB):** `kernveil.json` parsed strictly (`DisallowUnknownFields`, schema version check, no duplicate keys). Invalid config fails closed at startup.
3. **TB-3 (TCB -> Local Audit Journal):** Synchronous durable append + `fsync` before forwarding authorized operations. Integrity-chained via SHA-256; assumes host OS protects files from unauthorized modification.
4. **TB-4 (Gateway -> Upstream MCP Subprocess):** Explicit executable/args (no shell), allowlisted environment, explicit `cwd`, bounded request concurrency/timeouts, and server-initiated request blocking. **Does not provide OS kernel containment in Mission 00.**
5. **TB-5 (Gatekeeper -> PyPI / npm Registries):** HTTPS-only (or explicit local test endpoint in tests), bounded response size, strict timeout, redirect host validation, no code download or execution.
