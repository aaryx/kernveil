# Mission 08 Endurance & Reliability Report (`v0.8.0-rc.1`)

**Linux Confined Spawn Endurance (`WSL2 docker-desktop`, Kernel `6.6.87.2-microsoft-standard-WSL2`):**
- Command: `KERNVEIL_ENDURANCE_N=500 ./.artifacts/linux-bin/sandbox.test -test.v -test.run='^TestEndurance_ConfinedLaunches$'`
- Outcome: **PASS** (`27.42s`, `500/500` confined launches succeeded with zero orphan leaks)
- Latency Distribution (`N=500`):
  - Mean: `55 ms`
  - Median (`p50`): `54 ms`
  - `p95`: `77 ms`
  - `p99`: `94 ms`
  - Max: `107 ms`

**Windows / Portable Recovery Endurance (`internal/recovery`):**
- Included in full `-race` test run (`ok github.com/aaryx/kernveil/internal/recovery`, `19.554s`) and full `verify.ps1` / `verify-linux.ps1` gates.
