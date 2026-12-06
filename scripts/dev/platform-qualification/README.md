# KERNVEIL Native Linux Platform Qualification Harness

Reproducible, self-contained POSIX harness (`qualify-linux.sh`) for validating `kernveil CONFINED` enforcement on bare-metal Linux distributions and non-x86_64 architectures using strictly synthetic temporary data.

## Usage

From a source checkout (with Go `1.27.4` in `PATH`):

```sh
sh scripts/dev/platform-qualification/qualify-linux.sh --out /tmp/kernveil-platform-report.json
```

Using a pre-built `kernveil` binary (for example from a signed release archive or cross-compilation):

```sh
sh scripts/dev/platform-qualification/qualify-linux.sh --kernveil /usr/local/bin/kernveil --require-confined --out /tmp/kernveil-platform-report.json
```

## Privacy & Sanitization Guarantee

- Never reads user home files, `.ssh`, `.aws`, git credentials, or environment tokens.
- Records only structural host metadata (`os`, `arch`, `kernel_release`, `distro_id`, numeric `uid`, LSM sysctl status, cgroup v2 controller list) and synthetic pass/fail probe outcomes.
- On unsupported architectures (such as `linux/arm64` prior to native confinement support), verifies fail-closed exit `2` (`SANDBOX_UNSUPPORTED_PLATFORM`) unless `--require-confined` is passed.
