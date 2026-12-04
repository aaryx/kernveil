# Mission 07 Release Rehearsal, Installer & Footprint Report (`M07-021`..`M07-025`, `M07-032`..`M07-035`)

## 1. Local Release Rehearsal & Binary Acceptance Lab (`M07-032`, `M07-033`, `M07-035`)

Executed directly on the stripped `v0.7.0-rc.1` release binaries installed via `scripts/install/install.ps1` (Windows `amd64`) and `scripts/install/install.sh` (WSL2 `linux/amd64`):

- **Windows Release Binary (`kernveil.exe` `9,399,808 B`, `.zip` `4,052,575 B`):**
  - `version --json`: `version="v0.7.0-rc.1"`, `channel="rc"`, `build_status="pre-release"`, `module_path="github.com/aaryx/kernveil"`, `confined_supported=false`, `runtime_ai_ml_deps=false`.
  - `doctor --json`: `confined_mode_ready=false`, `npm_available=true`, `pip_available=true`.
  - Startup latency (`n=10` cold CLI `version --json` invocations): **`min=11.14 ms`**, **`median=13.69 ms`**, **`max=15.81 ms`**.
- **Linux Release Binary (`kernveil` `9,298,044 B`, `.tar.gz` `3,860,596 B`, executed on WSL2 `Linux 6.6.87.2`):**
  - `version --json`: `version="v0.7.0-rc.1"`, `implemented_modes=["GATEWAY","MONITOR","CONFINED"]`, `confined_supported=true`, `landlock_abi=3`.
  - `sandbox doctor --json`: `landlock_abi=3`, `seccomp_filter=true`, `confined_supported=true`.
  - `init` + `policy validate`: created default-deny `GATEWAY` config cleanly and validated schema/rules (`VALID`).
- **Compiled Binary State Continuity Across Upgrade (`TestCompiledReleaseBinaryJourneysAndStateContinuityAcrossUpgrade`):**
  - Built stripped `v0.6.0-sim` binary -> initialized `kernveil.json`, `identity` (`audit_checkpoint` & `evidence` keys), `snapshot create`, `audit.jsonl`, `audit checkpoint create`, `evidence export`.
  - Replaced executable with stripped `v0.7.0-rc.1` binary -> verified `version --json`, `doctor --config --json` (`config_status: "valid"`), `policy validate`, `audit verify`, `audit checkpoint verify`, `evidence verify`, and fail-closed refusal (`exit 2`) on unrecognized future `schema_version: 99`.

## 2. Cross-Platform Installer Verification & Fault Injection (`M07-034`)

| Installer / Test Scenario | Host / Shell | Expected Result | Observed Outcome |
|---|---|---|---|
| `install.ps1 -Version v0.7.0-rc.1 -LocalDir ...` | Windows PowerShell | Verify `SHA256SUMS`, validate ZIP paths, verify binary, install | **PASS** (`cf6966...87` verified; `version --json` ok) |
| `install.ps1` missing `SHA256SUMS` | Windows PowerShell | Refuse before extract (`exit != 0`) | **PASS** (`exit=1`, `kernveil.exe` absent) |
| `install.ps1` tampered `.zip` (`+1 byte`) | Windows PowerShell | Refuse on SHA-256 mismatch before extract | **PASS** (`exit=1`, `kernveil.exe` absent) |
| `install.ps1 -RequireSignature` without bundle | Windows PowerShell | Fail closed when signature unverified | **PASS** (`exit=1`, `kernveil.exe` absent) |
| `install.ps1 -BaseUrl http://127.0.0.1/rel` | Windows PowerShell | Reject non-HTTPS download URL | **PASS** (`exit=1`) |
| `install.ps1 -Uninstall` | Windows PowerShell | Remove binary, preserve `.kernveil` state | **PASS** (exe removed, `audit.sentinel` intact) |
| `install.sh --version v0.7.0-rc.1 --local-dir ...` | WSL2 `/bin/sh` (`BusyBox`) | Verify `SHA256SUMS`, tar safety, install `0755` | **PASS** (`3e715a...64` verified; `version --json` ok) |
| `install.sh --require-signature` without bundle | WSL2 `/bin/sh` | Fail closed when signature unverified | **PASS** (`exit=1`) |
| `install.sh --base-url http://127.0.0.1/rel` | WSL2 `/bin/sh` | Reject non-HTTPS URL | **PASS** (`exit=1`) |
| `install.sh` tampered `.tar.gz` (`+1 byte`) | WSL2 `/bin/sh` | Refuse on SHA-256 mismatch before extract | **PASS** (`exit=1`, `kernveil` absent) |
| `install.sh --uninstall` | WSL2 `/bin/sh` | Remove binary, preserve `~/.kernveil` state | **PASS** (bin removed, `state.marker` intact) |
