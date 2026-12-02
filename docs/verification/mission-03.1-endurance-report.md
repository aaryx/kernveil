# Mission 03.1 Confined Endurance Report

**Mission:** 03.1  
**Target Environment:** `docker-desktop` WSL2 (`Linux 6.6.87.2-microsoft-standard-WSL2 x86_64`, Landlock ABI `3`, UID `65534` `nobody`)  
**Test:** `TestEndurance_ConfinedLaunches` with `KERNVEIL_ENDURANCE_N=1000`

---

## 1. Execution Summary

- **Total sequential confined launches:** `1,000`
- **Status:** `PASS`
- **Total elapsed runtime:** `55.22s`
- **Failure / hang / zombie count:** `0`

---

## 2. Observed Latency Distribution

| Metric | Observed Latency |
|---|---|
| Mean | `55 ms` |
| p50 | `54 ms` |
| p95 | `81 ms` |
| p99 | `141 ms` |
| Max | `186 ms` |

---

## 3. Resource & Leak Hygiene Verification

- **Disk / tmpfs free space (`/dev/sdd`):** `43.5 MB` free before -> `43.5 MB` free after `1,000` confined launches (`0` leaked staging directories or orphan temp files).
- **Per-launch cycle invariants verified across all 1,000 runs:** full 6-namespace setup, Landlock ruleset enforcement, seccomp filter installation, `BoundaryEvidence` + `SessionID` two-phase attestation, clean exit, `audit.Journal` append, and process/FD teardown.
