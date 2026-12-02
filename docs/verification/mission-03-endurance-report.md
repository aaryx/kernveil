# Mission 03 Endurance Report

Host: `6.6.87.2-microsoft-standard-WSL2`, `linux/amd64`, running as root. Script:
`.tools/tmp/endurance.sh` (scratch). Transcript: `.tools/evidence/mission03-endurance.log`.

## 1. Procedure

1. `sandbox init` generates a strict profile for `/tmp/et` with `out` writable and `/bin/busybox`
   authorised; `sandbox validate` reports it VALID with digest
   `3591870af948613ed6dc9ba99481aa1159aad223288ba005ef6d8a613149f8d6`.
2. 100 sequential `kernveil run` invocations, each writing a distinct file into the writable root,
   sharing one audit journal and one session state directory.
3. After the loop: count outputs, session records, zombies, surviving processes, and verify the audit
   chain.

## 2. Results

```
profile: VALID: profile=strict-offline mode=CONFINED network=disabled digest=3591870a…
endurance: runs=100 ok=100 fail=0 elapsed_ms=6410 per_run_ms=64
endurance: output_files=100 session_records=100 zombies=0 surviving_kv_procs=0
audit: lines=300
HeadSequence: 300
Notice: Verified internal hash-chain consistency from genesis only. …
```

- 100/100 launches succeeded; no partial boundaries, no retries.
- 64 ms per launch including namespace creation, Landlock setup, seccomp install, attestation, exec,
  wait, session record and three audit appends.
- 100 output files, 100 distinct session records (`kvs-<hex>.json`), no collisions.
- 0 zombies, 0 surviving `kv` processes after the loop.
- 300 audit records (authorized, dispatched, exited per launch) with a chain that verifies from
  genesis.

## 3. Earlier run that looked like a failure

A first run reported `ok=5 fail=95` with `output_files=80`. The cause was the WSL distro's root
filesystem being at 100% (`/dev/sdd 127.2M … 0 available`): workloads died writing their output with
`ENOSPC`, the supervisor still recorded 3 audit records each. Space was reclaimed and the run above is
the clean measurement. This is recorded because "95 failures" would otherwise read as a confinement
defect; it was a host disk-full condition, and the supervisor behaved correctly under it.

## 4. Limits of this evidence

- 100 launches is a smoke-level endurance run, not a soak test; no multi-hour run was performed.
- One host, one kernel, one profile shape; no concurrent launches were exercised, so contention on the
  shared mapped uid and its `RLIMIT_NPROC` budget is unmeasured.
- Memory growth was not sampled over time (`VmRSS` of the shell is not evidence); there is no leak
  measurement for the supervisor across launches beyond "no surviving processes".
