# KERNVEIL — Fuzzing Report (Mission 00.1)

**Verification Date:** 2026-11-29  
**Toolchain:** `go1.27.4 windows/amd64` (12 fuzz workers)  
**Command Pattern:** `& 'D:\Project\KERNVEIL\scripts\dev\go.ps1' test -run='^$' '-fuzz=^<Target>$' -fuzztime=15s <Pkg>`

## Executed Fuzz Targets

| Target | Package | Duration | Total Executions | Peak Rate | Interesting Corpus | Result |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `FuzzParseBytes` | `internal/config` | `16.691s` | `279,006` | `49,056/sec` | `152` (3 seed + 149 new) | `PASS` |
| `FuzzParseMessage` | `internal/protocol` | `16.686s` | `487,483` | `69,426/sec` | `153` (3 seed + 150 new) | `PASS` |
| `FuzzAuditVerifyLine` | `internal/audit` | `16.634s` | `22` | `7/sec` | `1` | `PASS` |
| `FuzzPolicyEvaluate` | `internal/policy` | `15.741s` | `2,260,405` | `161,712/sec` | `94` (3 seed + 91 new) | `PASS` |
| `FuzzNormalizePackageName` | `internal/registry` | `16.197s` | `340,395` | `51,096/sec` | `168` (4 seed + 164 new) | `PASS` |

## Observations & Honest Notes

- Zero panics, crashes, or hangs occurred across all 5 fuzz campaigns (`3,367,311` total executions).
- **Throughput limitation note on `FuzzAuditVerifyLine`:** Because `FuzzAuditVerifyLine` creates a temporary directory and runs file-backed `audit.VerifyFile` per fuzz iteration on Windows NTFS, Windows file-creation I/O constrained execution to `22` runs over `16.634s`. Adding an in-memory `io.Reader` `VerifyReader` helper for fuzzing is recommended before scaling audit parser fuzzing.
