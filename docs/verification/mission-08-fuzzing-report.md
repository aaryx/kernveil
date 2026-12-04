# Mission 08 Extended Fuzzing Report (`v0.8.0-rc.1`)

All 10 priority parser, cryptographic, SSRF, protocol, policy, and artifact verification fuzzers executed cleanly under Go `1.27.4` with zero panics, zero data corruption, and zero invariant bypasses (~9.92 million total fuzz executions):

| Target | Package | Tier / Time | Total Executions | Corpus Entries | Outcome |
|---|---|---|---:|---:|---|
| `FuzzVerifySigstoreRooted` | `internal/provenance` | Tier-1 (`26.4s`) | `101,456` | `118` | **PASS (`0` crashes)** |
| `FuzzValidateIP` | `internal/netguard` | Tier-1 (`25.3s`) | `1,811,755` | `61` | **PASS (`0` crashes)** |
| `FuzzParseMessage` | `internal/protocol` | Tier-1 (`26.6s`) | `404,321` | `146` | **PASS (`0` crashes)** |
| `FuzzPolicyEvaluate` | `internal/policy` | Tier-1 (`25.7s`) | `3,529,649` | `104` | **PASS (`0` crashes)** |
| `FuzzProfileDecode` | `internal/sandbox` | Tier-2 (`11.8s`) | `708,837` | `386` | **PASS (`0` crashes)** |
| `FuzzDecodeCapabilityToken` | `internal/capabilitytoken` | Tier-2 (`11.7s`) | `111,041` | `61` | **PASS (`0` crashes)** |
| `FuzzDecodeCheckpoint` | `internal/checkpoint` | Tier-2 (`11.7s`) | `1,012,964` | `148` | **PASS (`0` crashes)** |
| `FuzzDecodeRecoveryPlan` | `internal/recovery` | Tier-2 (`11.7s`) | `441,360` | `322` | **PASS (`0` crashes)** |
| `FuzzEvaluate` | `internal/typosquat` | Tier-2 (`11.6s`) | `86,953` | `140` | **PASS (`0` crashes)** |
| `FuzzParseChecksums` | `internal/release` | Tier-2 (`12.3s`) | `1,709,673` | `131` | **PASS (`0` crashes)** |
| **Total** | **10 Targets** | — | **`9,918,009`** | **`1,617`** | **10/10 PASS** |

Additionally, `.github/workflows/ci.yml` runs 10s smoke fuzz replays across all 23 repository fuzz targets on every push/PR to `main`.
