# Real Confined `pip` Execution Evidence (Mission 03.1)

**Mission:** 03.1  
**Real Upstream `pip` Execution Status:** `NOT RUN` (blocked on host environment toolchain availability)  
**Go `installer.Mediator` Confined Code Path Status:** `PASS` (verified on Windows unit/mock tests and on Linux WSL2 via `TestMediator_RealConfinedRunnerOnLinux`)

---

## 1. Why Real `pip` Execution Is `NOT RUN`

An explicit inventory of all available environments during Mission 03.1 established:
- **Windows host:** Windows does not support KERNVEIL `CONFINED` mode (Linux namespaces + Landlock + seccomp).
- **Available Linux WSL2 runtime (`docker-desktop`):** Minimal appliance rootfs (`Linux 6.6.87.2-microsoft-standard-WSL2 x86_64`) containing BusyBox shell utilities (`sh`, `id`, `chmod`, `cp`) and Landlock ABI `3`, with **zero Python interpreter and zero `pip` installation** (`which python3` / `which pip` absent) and constrained writable overlay space (`43.5 MB` free on `/`).
- Because introducing unverified third-party rootfs downloads or unapproved environment mutations violates workspace hygiene, real `pip install --require-hashes --no-deps --no-index` against an offline wheel cache could not execute inside `docker-desktop`.

No simulated result is presented as real `pip` execution.

---

## 2. Verified Software Contract (`internal/installer` + `internal/cli`)

What **was** built and verified in Mission 03.1 for confined `pip_install_hashes`:
1. **`pkgid` strict pin verification before dispatch (`internal/installer/installer.go`):**
   - `pip_install_hashes` requires exact `<name>==<version>` specifiers (`pkgid.ParsePipSpec`) before building commands.
2. **Confinement preflight & profile validation:**
   - When `Mediator.ConfinedRunner` / `--profile` is active, `Mediator` validates `sandbox.Prepare` (`Profile` structural checks, `HostContext` protection against home dir & `AuditDir`/`StateDir`/`PolicyDirs`/`TrustDirs` exposure while allowing read-only `ArtifactDirs` wheel directories, and `sandbox.CheckSupported()`).
   - `pkgid` requirements file paths and offline wheelhouse directories are explicitly verified prior to execution.
3. **Unified runtime delegation (`internal/runtimeexec`):**
   - `ConfinedRunner` delegates exclusively to `runtimeexec.Run` with `ModeConfined` (removing `os/exec` duplication from `internal/installer`).
   - Enforces `Res.Confined == true` and records `confined=true` + `sandbox_session_id` in the audit journal.
4. **Fail-closed CLI behavior (`kernveil install apply --profile`):**
   - Refuses on Windows/unsupported hosts with `ExitUsageOrConfig` (`2`) before calling installer dispatch.

---

## 3. Reproduction Prerequisites for Conventional Linux Runner

To convert this `NOT RUN` check into `PASS` on Ubuntu / Debian / CI runner with Python installed:
1. Populate a local wheel cache directory `<wheelhouse>` with verified `.whl` artifacts and generate a hash-pinned `requirements.txt`.
2. Generate or configure a confinement profile granting `read_roots` to `/usr`, `/lib`, `<wheelhouse>`, and `write_roots` to `<venv_target>`.
3. Execute:
   ```bash
   kernveil install apply --plan plan.json --profile profile.json --audit audit.jsonl --state-dir state/ --confirm
   ```
4. Verify exit `0`, installed package inside `<venv_target>`, zero network egress (`CLONE_NEWNET`), and valid `audit.jsonl` with `confined: true`.
