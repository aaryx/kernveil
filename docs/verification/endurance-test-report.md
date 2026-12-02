# KERNVEIL — Bounded Subprocess Endurance Test Report (Mission 00.1)

**Verification Date:** 2026-11-29  
**Target Under Test:** Compiled `.artifacts/kernveil.exe proxy --config <tmp>/endurance.json -- .artifacts/mockmcp.exe` over real Windows OS stdio pipes

## Workload Mix & Parameters

- Handshake: `initialize` (`2026-07-28`), `notifications/initialized`, `tools/list`.
- Loop workload: `1,000` sequential JSON-RPC frames interleaved evenly (`250` allowed `fs_read` with `path="README.md"`, `250` policy-denied `shell_exec`, `250` argument-constraint-denied `fs_read` with `path="../secret"`, `250` malformed JSON frames).
- Host stderr drained concurrently by a dedicated background reader thread (avoiding Windows 4 KB OS stderr pipe blocking on repeated malformed-frame diagnostic logs).

## Observed Results

| Metric | Measured Value |
| :--- | :--- |
| Total mixed requests dispatched | `1,000` |
| Allowed upstream calls completed | `250` (`100%` matched IDs + expected upstream result) |
| Policy denials (`-32003`) | `500` (`100%` fail-closed, `0` leaked upstream) |
| Malformed frame rejections (`-32700`) | `250` (`0` session crashes) |
| Elapsed wall time | `1.292s` |
| Sustained mixed throughput | `773.92 req/s` |
| Proxy clean shutdown exit code | `0` (`ExitOK`) |
| Remaining garbage on stdout after stdin EOF | `0` bytes |
| Persisted audit records (`audit verify --json`) | `1,000` (`head_sequence: 1000`, `valid: true`) |
