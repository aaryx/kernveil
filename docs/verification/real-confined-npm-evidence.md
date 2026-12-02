# Real Confined `npm` Execution Evidence (Mission 03.1)

**Mission:** 03.1  
**Real Upstream `npm` Execution Status:** `NOT RUN` (blocked on native Linux Node.js / `npm` absence in `docker-desktop`)  
**Linux `ConfinedRunner` Synthetic Installer & `npm_ci_lockfile` Unit Matrix Status:** `PASS` (`TestMediator_RealConfinedRunnerOnLinux` + `TestMediatorPipArgumentsAndScriptPolicy`)

---

## 1. Why Real Upstream `npm` Execution Is `NOT RUN`

- `docker-desktop` WSL2 (`6.6.87.2-microsoft-standard-WSL2 x86_64`) contains **no native Linux Node.js or `npm` ELF binary**.
- Windows host `npm` (`npm.ps1` / `npm.exe` reachable via WSL2 interop path `/mnt/c/Program Files/nodejs/`) is a Windows PE/PowerShell entrypoint backed by the WSL2 host bridge — it cannot execute inside a confined Linux `CLONE_NEWUSER` / Landlock / seccomp child process.

Accordingly, real upstream `npm ci --offline --ignore-scripts` execution under Linux confinement remains `NOT RUN`.

---

## 2. What Was Verified (Distinct from Upstream `npm`)

1. **`TestMediator_RealConfinedRunnerOnLinux` (`docker-desktop` WSL2 `6.6.87.2-microsoft-standard-WSL2`):**
   - Compiled Linux `installer.test` binary executed real `installer.Mediator` wired to `sandbox.Prepare` + `runtimeexec.Run(ModeConfined)` against a verified local Linux binary (`/bin/sh`) inside `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET` + Landlock + seccomp.
   - Proved: installer preflight, offline artifact verification, `pkgid` package-pin enforcement, real kernel confinement (`res.Confined == true`, valid `SessionID`), host-state isolation (confined child could not access host sentinel or state dirs), and audit recording with `confined: true` and `sandbox_session_id`.
2. **`npm_ci_lockfile` hardened invocation checks (`internal/installer` + `pkgid`):**
   - Always injects `--offline` and `--ignore-scripts` unless explicit signed policy enables scripts (`AllowInstallScripts == false` default).
   - Validates `<name>@<exact-semver>` specifiers via `pkgid.ParseNPMSpec`.
   - Enforces fail-closed `CodeDeniedConfinement` if confinement preflight fails or `HostContext` overlaps protected runtime directories.

---

## 3. Reproduction Prerequisites for Conventional Linux Runner

To execute real confined `npm` on Ubuntu / Debian / CI runner:
1. Install native Linux Node.js & `npm` (`which npm` resolving to a native Linux binary).
2. Pre-populate a verified npm tarball cache (`--cache <offline_cache>`) and commit a matching `package-lock.json` (`integrity` SHA-512 hashes).
3. Run `kernveil install apply --plan npm-plan.json --profile npm-profile.json --audit audit.jsonl --state-dir state/ --confirm` and verify `--offline --ignore-scripts` installation with zero outbound network (`CLONE_NEWNET`).
